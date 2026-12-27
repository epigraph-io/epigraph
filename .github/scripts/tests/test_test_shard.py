"""Tests for .github/scripts/test-shard.py: the affected-shard selection, the
runner switch and its fork guard, the `test` gate, and the CI job graph that
wires them together.

Run from the repository root (the `plan` job does):

    python3 -m unittest discover -s .github/scripts/tests -v

The planner is loaded BY PATH, from TEST_SHARD_SCRIPT when it is set, so the
same tests can be pointed at another revision of the script:

    git show <rev>:.github/scripts/test-shard.py > /tmp/old.py
    TEST_SHARD_SCRIPT=/tmp/old.py python3 -m unittest discover -s .github/scripts/tests

and TEST_SHARD_WORKFLOW does the same for ci.yml.

The selection tests use the real workspace (`cargo metadata`, `git ls-files`)
rather than a hand-written graph: what they pin is that THIS repository's
dependency edges and source scans produce the selection, so an edge or a
ratchet that moves shows up here.
"""

import importlib.util
import io
import json
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.environ.get("TEST_SHARD_SCRIPT") or os.path.join(HERE, "..", "test-shard.py")
WORKFLOW = os.environ.get("TEST_SHARD_WORKFLOW") or os.path.join(HERE, "..", "..", "workflows", "ci.yml")


def load_planner():
    spec = importlib.util.spec_from_file_location("test_shard", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ts = load_planner()
_WORKSPACE = None


def workspace():
    """(root, pkgs, shards), loaded once: `cargo metadata` takes a second."""
    global _WORKSPACE
    if _WORKSPACE is None:
        root, pkgs = ts.load()
        _WORKSPACE = (root, pkgs, ts.plan(pkgs))
    return _WORKSPACE


_READS = None


def reads():
    """The real tree's source-scan reads, scanned once."""
    global _READS
    if _READS is None:
        root, pkgs, _shards = workspace()
        _READS = ts.scan_reads(root, pkgs, ts.package_dirs(root, pkgs), ts.git_files(root))
    return _READS


def pr_plan(changed, **env):
    """The plan for a same-repository pull request with this diff."""
    root, pkgs, shards = workspace()
    base = {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_HEAD_REF": "feature/x"}
    base.update(env)
    return ts.decide(root, pkgs, shards, base, changed=list(changed), reads=reads()[0])


def shard_ids(d):
    return set(d["ids"])


def shards_of(package):
    _root, _pkgs, shards = workspace()
    return {sid for sid, s in shards.items() if package in s["package"].split()}


class AffectedSelection(unittest.TestCase):
    def test_db_source_change_pulls_in_its_reverse_dependencies(self):
        d = pr_plan(["crates/epigraph-db/src/lib.rs"])
        self.assertEqual(d["mode"], "affected")
        for dependent in ("epigraph-api", "epigraph-mcp", "epigraph-cli", "epigraph-engine"):
            self.assertIn(dependent, d["whole"], dependent)
            self.assertEqual(
                d["whole"][dependent].split()[0], "depends", f"{dependent}: {d['whole'][dependent]}"
            )
        for package in ("epigraph-db", "epigraph-api", "epigraph-mcp", "epigraph-cli"):
            self.assertLessEqual(shards_of(package), shard_ids(d), package)
        self.assertIn("engine-embeddings", shard_ids(d))
        # jobs and engine-integration-tests depend on db, so the gated jobs run.
        self.assertTrue(all(d["run"].values()), d["run"])

    def test_a_dependency_is_not_pulled_in_by_its_dependent(self):
        # epigraph-api depends on epigraph-db; an api change must not run db's
        # whole suite. It runs only db's test targets that read api's sources.
        d = pr_plan(["crates/epigraph-api/src/lib.rs"])
        self.assertNotIn("epigraph-db", d["whole"])
        self.assertFalse(shards_of("epigraph-db") & shard_ids(d))
        self.assertIn(ts.SCANS, shard_ids(d))
        self.assertTrue(d["partial"].get("epigraph-db"), d["partial"])
        self.assertLessEqual(shards_of("epigraph-api") | shards_of("epigraph-cli"), shard_ids(d))

    def test_docs_only_change_runs_only_the_docs_scan_and_no_gated_job(self):
        # Any path under docs/ selects epigraph-core's doc_links and nothing
        # else: it walks docs/ (the index docs/README.md must link every entry
        # there), so an added or removed docs file is a change it reads. It is
        # a std-only source scan, in the source-scans shard; no package suite
        # and no package-scoped gated job runs. (The runbooks are also read by
        # db tests, and the configuration docs by env_var_docs; see the tests
        # below.) The NON_LIGHT_JOBS are not package-scoped: PythonGate pins
        # them.
        d = pr_plan(["docs/superpowers/plans/2026-11-14-a-plan.md", "docs/governance/release-policy.md"])
        self.assertEqual(d["mode"], "affected")
        self.assertEqual(d["ids"], [ts.SCANS])
        self.assertEqual(d["whole"], {})
        self.assertEqual({k: sorted(v) for k, v in d["partial"].items()}, {"epigraph-core": ["doc_links"]})
        self.assertEqual(
            {job: on for job, on in d["run"].items() if job in ts.EXTRA_JOBS},
            {job: False for job in ts.EXTRA_JOBS},
        )

    def test_a_configuration_doc_change_runs_the_env_var_docs_lint(self):
        # Deleting a variable's row from docs/deploy.md fails env_var_docs.
        for path in ("docs/deploy.md", "README.md", "services/explorer/README.md"):
            d = pr_plan([path])
            self.assertIn("env_var_docs", d["partial"].get("epigraph-engine", {}), path)

    def test_deleting_or_renaming_any_file_runs_doc_links(self):
        # doc_links resolves README.md's and docs/intro's relative links, and
        # a link can point anywhere in the tree. A path the change deletes or
        # renames away (absent from the tree under test) may be a link
        # target; an edited file that still exists cannot break a link.
        # decide() computes the reads itself here, with the change's paths.
        root, pkgs, shards = workspace()
        env = {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_HEAD_REF": "feature/x"}
        gone = "docs/governance/a-renamed-away-page.md"
        self.assertFalse(os.path.lexists(os.path.join(root, gone)))
        d = ts.decide(root, pkgs, shards, env, changed=[gone])
        self.assertIn("doc_links", d["partial"].get("epigraph-core", {}), d["partial"])
        self.assertEqual(d["ids"], [ts.SCANS])
        # An edited file outside docs/ (which doc_links walks) that still
        # exists selects no doc_links.
        kept = ts.decide(root, pkgs, shards, env, changed=["scripts/_api_client.py"])
        self.assertNotIn("epigraph-core", kept["partial"])

    def test_python_outside_scripts_runs_no_shard(self):
        d = pr_plan(["tools/kanban/board.py", "tests/dedup/test_x.py", "tests/theme/conftest.py"])
        self.assertEqual(d["ids"], [])

    def test_a_runbook_read_by_db_tests_runs_only_those_targets(self):
        d = pr_plan(["docs/runbooks/124-undo.sql"])
        self.assertEqual(d["ids"], [ts.SCANS])
        # epigraph-core for doc_links, which walks all of docs/.
        self.assertEqual(set(d["partial"]), {"epigraph-db", "epigraph-core"})
        self.assertEqual(sorted(d["partial"]["epigraph-core"]), ["doc_links"])
        self.assertEqual(d["whole"], {})

    def test_a_test_only_change_does_not_reach_dependents(self):
        # A new file: no other package's scan names it, so only db runs.
        d = pr_plan(["crates/epigraph-db/tests/a_new_test_file.rs"])
        self.assertEqual(set(d["whole"]), {"epigraph-db"})
        self.assertEqual(shard_ids(d), shards_of("epigraph-db"))

    def test_migrations_change_runs_the_full_set(self):
        d = pr_plan(["migrations/999_new.sql"])
        self.assertEqual(d["mode"], "full")
        _root, _pkgs, shards = workspace()
        self.assertEqual(d["ids"], list(shards))
        self.assertTrue(all(d["run"].values()))

    def test_shard_script_change_runs_the_full_set(self):
        d = pr_plan([".github/scripts/test-shard.py"])
        self.assertEqual(d["mode"], "full")

    def test_every_listed_full_path_runs_the_full_set(self):
        for path in (
            "Cargo.lock",
            "Cargo.toml",
            ".github/workflows/explorer.yml",
            "rust-toolchain.toml",
            ".sqlx/query-abc.json",
            ".cargo/config.toml",
        ):
            self.assertEqual(pr_plan(["docs/x.md", path])["mode"], "full", path)

    def test_a_crate_manifest_is_that_crate_not_the_full_set(self):
        d = pr_plan(["crates/epigraph-cli/Cargo.toml"])
        self.assertEqual(d["mode"], "affected")
        self.assertIn("epigraph-cli", d["whole"])

    def test_source_scans_shard_runs_per_package_at_its_thread_count(self):
        d = pr_plan(["crates/epigraph-api/src/lib.rs"])
        entry = [e for e in d["matrix"]["include"] if e["shard"] == ts.SCANS]
        self.assertEqual(len(entry), 1)
        self.assertFalse(entry[0]["save"])
        invocations = dict(
            (args[1], (threads, args)) for threads, args in ts.scan_invocations(json.loads(entry[0]["targets"]))
        )
        threads, args = invocations["epigraph-db"]
        self.assertEqual(threads, 4)
        self.assertEqual(args[:2], ["-p", "epigraph-db"])
        self.assertEqual(args[2::2], ["--test"] * (len(args[2:]) // 2))
        self.assertTrue(args[3:])

    def test_a_new_script_runs_the_dsn_lint_that_walks_scripts(self):
        # no_unmaintained_dsn walks repo_root().join("scripts") for *.py and
        # fails on a new psycopg2.connect( that skips the maintenance DSN; a
        # script it does not already name must still select it.
        for path in ("scripts/a_new_backfill.py", "scripts/lib/a_new_helper.py"):
            d = pr_plan([path])
            self.assertIn("no_unmaintained_dsn", d["partial"].get("epigraph-db", {}), path)

    def test_deleting_a_file_a_test_reads_still_runs_that_test(self):
        # The PR's HEAD no longer has docs/tenancy.md; the tests that read it
        # (and would fail on main) must still be selected. decide() computes
        # the reads itself here, against HEAD's file list without the file.
        from unittest import mock

        root, pkgs, shards = workspace()
        present = pr_plan(["docs/tenancy.md"])
        self.assertTrue(present["partial"], "the fixture file is no longer read by any test")
        head = [f for f in ts.git_files(root) if f != "docs/tenancy.md"]
        with mock.patch.object(ts, "git_files", return_value=head):
            env = {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_HEAD_REF": "feature/x"}
            gone = ts.decide(root, pkgs, shards, env, changed=["docs/tenancy.md"])
        self.assertEqual(gone["partial"], present["partial"])
        self.assertEqual(gone["ids"], [ts.SCANS])

    def test_a_package_a_selected_shard_covers_gets_no_scan_targets(self):
        # A db source change selects workspace-rest (jobs etc. depend on db),
        # which runs epigraph-crypto in full, so crypto's ratchet is not also
        # in source-scans.
        d = pr_plan(["crates/epigraph-db/src/lib.rs"])
        self.assertNotIn(ts.SCANS, shard_ids(d))


class SourceScanDetection(unittest.TestCase):
    """`scan_reads` on a synthetic tree, so the rules are pinned independent
    of what this repository's tests happen to read today."""

    def tree(self, files):
        root = tempfile.mkdtemp()
        for path, text in files.items():
            full = os.path.join(root, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w") as fh:
                fh.write(text)
        pkgs = {}
        for name in ("alpha", "beta"):
            d = os.path.join(root, "crates", name)
            pkgs[name] = {
                "manifest_path": os.path.join(d, "Cargo.toml"),
                "dependencies": [],
                "features": {},
                "targets": [
                    {"kind": ["lib"], "name": name, "src_path": os.path.join(d, "src", "lib.rs")},
                    {"kind": ["test"], "name": "scan", "src_path": os.path.join(d, "tests", "scan.rs")},
                ],
            }
        dirs = ts.package_dirs(root, pkgs)
        return root, pkgs, dirs, sorted(files)

    BASE = {
        "crates/alpha/Cargo.toml": "",
        "crates/alpha/src/lib.rs": "",
        "crates/beta/Cargo.toml": "",
        "crates/beta/src/lib.rs": "",
        "crates/beta/src/routes.rs": "",
        "docs/runbooks/1-undo.sql": "",
        "calibration.toml": "",
    }

    def test_literal_reads_are_found_relative_to_the_manifest_and_the_root(self):
        files = dict(self.BASE)
        files["crates/alpha/tests/scan.rs"] = (
            'const A: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../beta/src/routes.rs");\n'
            'fn f(root: &Path) { root.join("docs/runbooks/1-undo.sql"); }\n'
            '// "calibration.toml" in a comment is not a read\n'
        )
        root, pkgs, dirs, names = self.tree(files)
        reads, walkers = ts.scan_reads(root, pkgs, dirs, names)
        found = {(r[0], r[2], r[3], r[4]) for r in reads}
        self.assertIn(("alpha", "crates/beta/src/routes.rs", ts.TARGETS, ("scan",)), found)
        self.assertIn(("alpha", "docs/runbooks/1-undo.sql", ts.TARGETS, ("scan",)), found)
        self.assertNotIn("calibration.toml", {r[2] for r in reads})
        self.assertEqual(walkers, set())

    def test_an_include_in_library_code_propagates(self):
        files = dict(self.BASE)
        files["crates/alpha/src/lib.rs"] = 'const C: &str = include_str!("../../../calibration.toml");\n'
        root, pkgs, dirs, names = self.tree(files)
        reads, _ = ts.scan_reads(root, pkgs, dirs, names)
        self.assertIn(("alpha", "calibration.toml", ts.PROPAGATES), {(r[0], r[2], r[3]) for r in reads})

    def test_a_read_in_a_unit_test_module_stays_in_the_package(self):
        files = dict(self.BASE)
        files["crates/alpha/src/lib.rs"] = '#[cfg(test)]\nmod tests { const P: &str = "docs/runbooks/1-undo.sql"; }\n'
        root, pkgs, dirs, names = self.tree(files)
        reads, _ = ts.scan_reads(root, pkgs, dirs, names)
        self.assertEqual({(r[2], r[3]) for r in reads}, {("docs/runbooks/1-undo.sql", ts.PACKAGE)})

    def test_an_undeclared_whole_tree_walk_is_flagged(self):
        files = dict(self.BASE)
        files["crates/alpha/tests/scan.rs"] = (
            'fn root() -> PathBuf { Path::new(env!("CARGO_MANIFEST_DIR")).join("../..") }\n'
            'fn walk() { for e in std::fs::read_dir(root().join("crates")).unwrap() {} }\n'
        )
        root, pkgs, dirs, names = self.tree(files)
        _reads, walkers = ts.scan_reads(root, pkgs, dirs, names)
        self.assertEqual(walkers, {"crates/alpha/tests/scan.rs"})
        out = io.StringIO()
        self.assertFalse(ts.check_walkers(walkers, declared={}, out=out))
        self.assertIn("FAIL crates/alpha/tests/scan.rs", out.getvalue())
        self.assertTrue(ts.check_walkers(walkers, declared={"crates/alpha/tests/scan.rs": ()}, out=out))

    def test_a_walk_from_a_joined_top_level_directory_reads_all_of_it(self):
        files = dict(self.BASE)
        files["scripts/old.py"] = ""
        files["crates/alpha/tests/scan.rs"] = (
            'fn root() -> PathBuf { Path::new(env!("CARGO_MANIFEST_DIR")).join("../..") }\n'
            'fn walk() { for e in std::fs::read_dir(root().join("scripts")).unwrap() {} }\n'
        )
        files["crates/beta/tests/scan.rs"] = (
            'fn root() -> PathBuf { Path::new(env!("CARGO_MANIFEST_DIR")).join("../..") }\n'
            'const TABLES: &[&str] = &["scripts"];\n'
            'fn walk() { for e in std::fs::read_dir(root().join("crates")).unwrap() {} }\n'
        )
        root, pkgs, dirs, names = self.tree(files)
        reads, walkers = ts.scan_reads(root, pkgs, dirs, names)
        self.assertEqual(walkers, {"crates/alpha/tests/scan.rs", "crates/beta/tests/scan.rs"})
        found = {(r[0], r[2], r[3], r[4]) for r in reads}
        self.assertIn(("alpha", "scripts", ts.TARGETS, ("scan",)), found)
        # A word that is not joined onto a path is not a read, and `crates`
        # is left to WALKERS' globs.
        self.assertNotIn("beta", {r[0] for r in reads})
        whole, partial = ts.affected(["scripts/new.py"], pkgs, dirs, reads)
        self.assertEqual((whole, set(partial)), ({}, {"alpha"}))

    def test_a_read_of_a_deleted_file_is_still_a_read(self):
        files = dict(self.BASE)
        files["crates/alpha/tests/scan.rs"] = 'fn f(root: &Path) { root.join("docs/runbooks/2-undo.sql"); }\n'
        root, pkgs, dirs, names = self.tree(files)
        # 2-undo.sql exists only in the base: the change deletes it.
        reads, _ = ts.scan_reads(root, pkgs, dirs, names)
        self.assertEqual(reads, [])
        reads, _ = ts.scan_reads(root, pkgs, dirs, names, gone=["docs/runbooks/2-undo.sql"])
        whole, partial = ts.affected(["docs/runbooks/2-undo.sql"], pkgs, dirs, reads)
        self.assertEqual(whole, {})
        self.assertEqual({p: set(ts_) for p, ts_ in partial.items()}, {"alpha": {"scan"}})

    def test_a_deleted_path_is_a_read_of_every_deletion_reader(self):
        from unittest import mock

        files = dict(self.BASE)
        files["crates/alpha/tests/scan.rs"] = "fn links() {}\n"
        root, pkgs, dirs, names = self.tree(files)
        with mock.patch.dict(ts.DELETION_READERS, {"crates/alpha/tests/scan.rs": "links"}, clear=True):
            # calibration.toml is edited (still on disk); old/page.md is gone.
            reads, _ = ts.scan_reads(root, pkgs, dirs, names, gone=["calibration.toml", "old/page.md"])
        self.assertEqual({(r[0], r[2], r[3], r[4]) for r in reads}, {("alpha", "old/page.md", ts.TARGETS, ("scan",))})
        whole, partial = ts.affected(["old/page.md"], pkgs, dirs, reads)
        self.assertEqual((whole, {p: set(t) for p, t in partial.items()}), ({}, {"alpha": {"scan"}}))
        whole, partial = ts.affected(["calibration.toml"], pkgs, dirs, reads)
        self.assertEqual((whole, partial), ({}, {}))

    def test_the_real_tree_declares_every_walker(self):
        self.assertEqual(reads()[1], set(ts.WALKERS))


class Dealing(unittest.TestCase):
    """How a sharded package's test targets are spread over its shards."""

    MINUTES = {"unlisted": 1.0, "unit and doc tests": 3.0, "heavy": {"m": 9.0, "z": 4.0}}

    def test_every_target_is_dealt_once_and_the_time_is_even(self):
        names = [chr(c) for c in range(ord("a"), ord("z") + 1)]
        hands = ts.deal(names, 4, self.MINUTES)
        self.assertEqual(sorted(t for h in hands for t in h), names)
        load = [sum(self.MINUTES["heavy"].get(t, 1.0) for t in h) for h in hands]
        load[0] += self.MINUTES["unit and doc tests"]
        self.assertEqual(sum(load), 40.0)
        self.assertLessEqual(max(load) - min(load), 1.0)

    def test_without_minutes_targets_are_dealt_by_position(self):
        self.assertEqual(ts.deal(list("abcde"), 2), [["a", "c", "e"], ["b", "d"]])

    def test_a_heavy_name_that_is_no_target_loses_nothing(self):
        minutes = dict(self.MINUTES, heavy={"gone": 9.0})
        hands = ts.deal(list("abcde"), 2, minutes)
        self.assertEqual(sorted(t for h in hands for t in h), list("abcde"))

    def test_the_shards_dealt_by_time_are_planned_even(self):
        _root, pkgs, shards = workspace()
        self.assertEqual(set(ts.TARGET_MINUTES), {"epigraph-api", "epigraph-db", "epigraph-mcp"})
        for package, minutes in ts.TARGET_MINUTES.items():
            mine = [s for s in shards.values() if s["package"] == package]
            self.assertEqual(sorted(t for s in mine for t in s["tests"]), ts.targets(pkgs[package])[0])
            load = [sum(minutes["heavy"].get(t, minutes["unlisted"]) for t in s["tests"]) for s in mine]
            load[0] += minutes["unit and doc tests"]
            self.assertLess(max(load) - min(load), 1.0, (package, load))


class ScriptLocation(unittest.TestCase):
    """Which workspace the planner plans, in place and as a copy."""

    def test_in_place_it_plans_its_own_workspace(self):
        root, _pkgs, _shards = workspace()
        here = os.path.join(root, ".github", "scripts", "test-shard.py")
        self.assertEqual(ts.manifest_of(here), os.path.join(root, "Cargo.toml"))

    def test_a_copy_plans_the_workspace_it_is_run_from(self):
        # The local gate (ci-shards) runs copies from its cache directory and
        # from each mirror's .ci-shards/. A copy must not climb two levels
        # from wherever it was put and plan, or fail on, that directory.
        import shutil
        import subprocess
        import sys

        root, _pkgs, shards = workspace()
        with tempfile.TemporaryDirectory() as tmp:
            for sub in ("cache", os.path.join("mirror", ".ci-shards"), os.path.join("x", "scripts")):
                copy = os.path.join(tmp, sub, "test-shard.py")
                os.makedirs(os.path.dirname(copy))
                shutil.copy(SCRIPT, copy)
                out = subprocess.run(
                    [sys.executable, copy, "matrix"], cwd=root, capture_output=True, text=True
                )
                self.assertEqual(out.returncode, 0, f"{sub}: {out.stderr[-400:]}")
                ids = [e["shard"] for e in json.loads(out.stdout)["include"]]
                self.assertEqual(ids, list(shards), sub)


class LocalGate(unittest.TestCase):
    """The command-line selection a local gate drives (ci-shards)."""

    def git(self, root, *args):
        import subprocess

        subprocess.run(
            ["git", "-C", root, "-c", "user.name=t", "-c", "user.email=t@t", *args],
            check=True,
            capture_output=True,
        )

    def test_a_local_diff_includes_uncommitted_and_untracked_files(self):
        with tempfile.TemporaryDirectory() as root:
            self.git(root, "init", "-q")
            for name in ("kept.txt", "edited.txt", "deleted.txt"):
                with open(os.path.join(root, name), "w") as fh:
                    fh.write("x\n")
            with open(os.path.join(root, ".gitignore"), "w") as fh:
                fh.write("ignored.txt\n")
            self.git(root, "add", "-A")
            self.git(root, "commit", "-qm", "base")
            self.git(root, "tag", "base")
            with open(os.path.join(root, "committed.txt"), "w") as fh:
                fh.write("x\n")
            self.git(root, "add", "committed.txt")
            self.git(root, "commit", "-qm", "change")
            with open(os.path.join(root, "edited.txt"), "a") as fh:
                fh.write("y\n")
            os.remove(os.path.join(root, "deleted.txt"))
            for name in ("untracked.txt", "ignored.txt"):
                with open(os.path.join(root, name), "w") as fh:
                    fh.write("x\n")
            self.assertEqual(ts.changed_paths(root, "base"), ["committed.txt"])
            self.assertEqual(
                ts.changed_paths(root, "base", worktree=True),
                ["committed.txt", "deleted.txt", "edited.txt", "untracked.txt"],
            )

    def test_only_a_local_run_diffs_the_working_tree(self):
        from unittest import mock

        root, pkgs, shards = workspace()
        seen = []

        def fake(_root, base, worktree=False):
            seen.append((base, worktree))
            return ["docs/deploy.md"]

        with mock.patch.object(ts, "changed_paths", side_effect=fake), mock.patch.object(
            ts, "head_is_merge", return_value=True
        ):
            ts.decide(root, pkgs, shards, {"GITHUB_EVENT_NAME": "pull_request", "DIFF_BASE": "HEAD^1"}, reads=[])
            ts.decide(
                root,
                pkgs,
                shards,
                {"GITHUB_EVENT_NAME": "pull_request", "DIFF_BASE": "origin/main", "DIFF_WORKTREE": "1"},
                reads=[],
            )
        self.assertEqual(seen, [("HEAD^1", False), ("origin/main", True)])

    def test_affected_prints_the_matrix_on_stdout_and_the_reasons_on_stderr(self):
        import subprocess
        import sys

        root, _pkgs, shards = workspace()
        for argv in (["affected", "HEAD"], ["affected", "--base", "HEAD"], ["matrix", "--base", "HEAD"]):
            out = subprocess.run([sys.executable, SCRIPT, *argv], cwd=root, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr[-400:])
            include = json.loads(out.stdout)["include"]
            self.assertLessEqual({e["shard"] for e in include}, set(shards) | {ts.SCANS}, argv)
            if argv[0] == "affected":
                self.assertIn("mode: ", out.stderr, argv)
        out = subprocess.run([sys.executable, SCRIPT, "affected"], cwd=root, capture_output=True, text=True)
        self.assertEqual(out.returncode, 2)


class EventPolicy(unittest.TestCase):
    def test_non_pull_request_events_run_the_full_set(self):
        for event in ("push", "merge_group", "workflow_dispatch", "schedule", "something_new"):
            d = pr_plan(["docs/x.md"], GITHUB_EVENT_NAME=event)
            self.assertEqual(d["mode"], "full", event)

    def test_staging_and_integration_heads_run_the_full_set(self):
        for head in (
            "integration/2026-11-14",
            "integration/a/b",
            "staging/nightly-1114",
            "backlog/base-20261114",
            "atlas/w3-base",
        ):
            self.assertEqual(pr_plan(["docs/x.md"], GITHUB_HEAD_REF=head)["mode"], "full", head)

    def test_ordinary_heads_are_narrowed(self):
        for head in ("perf/ci-affected-shards", "atlas/w3", "backlog/b07", "claude/staging-fix"):
            self.assertEqual(pr_plan(["docs/x.md"], GITHUB_HEAD_REF=head)["mode"], "affected", head)

    def test_the_ci_full_label_runs_the_full_set(self):
        d = pr_plan(["docs/x.md"], PR_LABELS=json.dumps(["documentation", "ci:full"]))
        self.assertEqual(d["mode"], "full")
        d = pr_plan(["docs/x.md"], PR_LABELS=json.dumps(["documentation"]))
        self.assertEqual(d["mode"], "affected")

    def test_an_undiffable_pull_request_runs_the_full_set(self):
        root, pkgs, shards = workspace()
        env = {"GITHUB_EVENT_NAME": "pull_request", "DIFF_BASE": "no-such-ref-anywhere"}
        self.assertEqual(ts.decide(root, pkgs, shards, env)["mode"], "full")
        env = {"GITHUB_EVENT_NAME": "pull_request"}
        self.assertEqual(ts.decide(root, pkgs, shards, env)["mode"], "full")


class LightPlan(unittest.TestCase):
    """The burndown's fix/triage-* pull requests (operator ruling 2026-11-27)."""

    LIGHT_HEAD = "fix/triage-d1127c-05-abc"

    def test_a_light_head_runs_only_the_light_targets(self):
        d = pr_plan(["crates/epigraph-db/src/repos/claim.rs"], GITHUB_HEAD_REF=self.LIGHT_HEAD)
        self.assertEqual(d["mode"], "light")
        self.assertEqual(d["ids"], [ts.SCANS])
        [entry] = d["matrix"]["include"]
        self.assertEqual(entry["shard"], ts.SCANS)
        self.assertFalse(entry["save"])
        got = json.loads(entry["targets"])
        # Source scans that fix PRs broke without a light run noticing.
        self.assertIn("no_role_blind_belief_reads", got["epigraph-db"])
        self.assertIn("readme_bin_classification", got.get("epigraph-cli", []))
        root, pkgs, _shards = workspace()
        self.assertEqual(got, {p: sorted(t) for p, t in ts.light_targets(root, pkgs).items()})
        for package, names in ts.LIGHT_TARGETS.items():
            self.assertLessEqual(set(names), set(got[package]), package)
        self.assertEqual(
            d["run"],
            {"test-shard": True, "test-extra": False, "lint-features": False, "python": False, "kanban": False},
        )

    def test_a_light_head_is_light_whatever_it_changes(self):
        # Every FULL_PATHS kind and an api change that would select 4+ shards.
        for changed in (
            ["migrations/300_x.sql"],
            [".github/workflows/ci.yml"],
            ["Cargo.lock"],
            ["rust-toolchain.toml"],
            ["crates/epigraph-api/src/lib.rs"],
            ["docs/x.md"],
        ):
            d = pr_plan(changed, GITHUB_HEAD_REF=self.LIGHT_HEAD)
            self.assertEqual(d["mode"], "light", changed)
            self.assertEqual(d["ids"], [ts.SCANS], changed)

    def test_a_light_head_does_not_need_a_diff(self):
        root, pkgs, shards = workspace()
        env = {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_HEAD_REF": self.LIGHT_HEAD}
        self.assertEqual(ts.decide(root, pkgs, shards, env)["mode"], "light")

    def test_the_ci_full_label_beats_the_light_plan(self):
        d = pr_plan(["docs/x.md"], GITHUB_HEAD_REF=self.LIGHT_HEAD, PR_LABELS=json.dumps(["ci:full"]))
        self.assertEqual(d["mode"], "full")
        self.assertTrue(all(d["run"].values()))

    def test_only_fix_triage_heads_are_light(self):
        for head in ("fix/other", "fix/triage", "chore/light-ci-fix-prs", "triage/fix-x", "feature/fix/triage-x"):
            d = pr_plan(["docs/x.md"], GITHUB_HEAD_REF=head)
            self.assertEqual(d["mode"], "affected", head)
        # A staging PR is full even when a light head's name were a prefix.
        self.assertEqual(pr_plan(["docs/x.md"], GITHUB_HEAD_REF="integration/20261127")["mode"], "full")

    def test_only_pull_requests_are_light(self):
        for event in ("push", "workflow_dispatch", "schedule"):
            d = pr_plan(["docs/x.md"], GITHUB_EVENT_NAME=event, GITHUB_HEAD_REF=self.LIGHT_HEAD)
            self.assertEqual(d["mode"], "full", event)

    def test_the_gate_passes_a_light_run_and_fails_a_red_ratchet(self):
        # The run flags the planner gives a light head, and the results a
        # light run reports: the `python` and `kanban` jobs are skipped there
        # (LIGHT PLAN in ci.yml) and the gate, which needs them, must accept
        # that skip.
        run = json.dumps(pr_plan(["docs/x.md"], GITHUB_HEAD_REF=self.LIGHT_HEAD)["run"])

        def needs(shard):
            return {
                "plan": {"result": "success", "outputs": {"run": run}},
                "test-shard": {"result": shard},
                "test-extra": {"result": "skipped"},
                "lint-features": {"result": "skipped"},
                "python": {"result": "skipped"},
                "kanban": {"result": "skipped"},
            }

        self.assertEqual(ts.gate(needs("success")), [])
        self.assertTrue(ts.gate(needs("failure")))

    def test_every_light_target_exists(self):
        _root, pkgs, _shards = workspace()
        out = io.StringIO()
        self.assertTrue(ts.check_light_targets(pkgs, out), out.getvalue())

    def test_a_missing_light_target_fails_check(self):
        _root, pkgs, _shards = workspace()
        saved = ts.LIGHT_TARGETS
        for bad in ({"epigraph-db": ("no_such_ratchet",)}, {"no-such-crate": ("x",)}):
            ts.LIGHT_TARGETS = bad
            try:
                out = io.StringIO()
                self.assertFalse(ts.check_light_targets(pkgs, out), bad)
                self.assertIn("FAIL LIGHT_TARGETS", out.getvalue())
            finally:
                ts.LIGHT_TARGETS = saved


class SourceOnlyTargets(unittest.TestCase):
    """The rule that puts a test target in the light plan without a list."""

    READS = 'fn src() -> String { std::fs::read_to_string("src/lib.rs").unwrap() }\n'

    def found(self, **files):
        """Whether target `t` counts, with tests/t.rs and helpers as given."""
        with tempfile.TemporaryDirectory() as root:
            for name, text in files.items():
                path = os.path.join(root, "crates/x/tests", name.replace("__", "/") + ".rs")
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
            pkg = {
                "manifest_path": os.path.join(root, "crates/x/Cargo.toml"),
                "features": {},
                "targets": [{"name": "t", "kind": ["test"], "src_path": os.path.join(root, "crates/x/tests/t.rs")}],
            }
            return ts.source_only_targets(root, {"x": pkg}) == {"x": ["t"]}

    def test_a_new_source_scan_is_found(self):
        self.assertTrue(self.found(t=self.READS + "#[test]\nfn a() { src(); }"))
        self.assertTrue(self.found(t='const M: &str = include_str!("../Cargo.toml");\n#[test]\nfn a() {}'))

        self.assertTrue(self.found(t='#[test]\nfn a() { std::fs::read_dir("src").unwrap(); }'))
        self.assertTrue(self.found(t='#[test]\nfn a() { h::scan(env!("CARGO_MANIFEST_DIR")); }'))

    def test_a_test_that_reads_no_file_is_not(self):
        self.assertFalse(self.found(t="#[test]\nfn a() { assert_eq!(1 + 1, 2); }"))

    def test_a_test_that_does_more_than_read_is_not(self):
        for more in (
            "#[sqlx::test]\nasync fn a(p: PgPool) {}",
            '#[sqlx::test(migrations = "../../migrations")]\nasync fn a(p: PgPool) {}',
            "#[tokio::test]\nasync fn a() {}",
            "#[test]\nfn a() { rt().block_on(b()); }",
            '#[test]\nfn a() { std::process::Command::new("sh"); }',
            "#[test]\nfn a() { tokio::runtime::Handle::current(); }",
            '#[test]\nfn a() { reqwest::blocking::get("http://x"); }',
            '#[test]\nfn a() { std::net::TcpListener::bind("127.0.0.1:0"); }',
        ):
            self.assertFalse(self.found(t=self.READS + more), more)

    def test_what_a_scan_searches_for_is_not_what_it_does(self):
        self.assertTrue(self.found(t=self.READS + """#[test]
            fn a() {
                // #[sqlx::test]
                /* #[sqlx::test] */
                let quote = '"';
                assert!(!src().contains("#[sqlx::test]") && !src().contains(r#"Command::new("sh")"#));
            }"""))

    def test_declared_modules_count(self):
        scan = "#[test]\nfn a() { h::src(); }"
        reader = "pub " + self.READS
        self.assertTrue(self.found(t="mod h;\n" + scan, h=reader))
        self.assertTrue(self.found(t="mod h;\n" + scan, h__mod=reader))
        self.assertTrue(self.found(t='#[path = "sub/h.rs"]\nmod h;\n' + scan, sub__h=reader))
        self.assertTrue(self.found(t='#[path = "sub/h.rs"]\npub mod h;\n' + scan, sub__h=reader))
        self.assertFalse(self.found(t="mod h;\n" + self.READS + scan, h="#[tokio::test]\nasync fn b() {}"))
        # A module named inside a string literal is not declared.
        text = self.READS + '#[test]\nfn a() { src(); let s = r#"\nmod h;\n"#; }'
        self.assertTrue(self.found(t=text, h="#[tokio::test]\nasync fn b() {}"))


class PythonGate(unittest.TestCase):
    """The `python` job is a gate, not advisory (backlog 4ea6edba): the `test`
    check fails when it fails, on every plan that runs it."""

    LIGHT_HEAD = LightPlan.LIGHT_HEAD

    def needs(self, d, python):
        out = {"plan": {"result": "success", "outputs": {"run": json.dumps(d["run"])}}}
        for job in ("test-shard",) + tuple(ts.EXTRA_JOBS):
            out[job] = {"result": "success" if d["run"][job] else "skipped"}
        out["python"] = {"result": python}
        return out

    def test_it_runs_on_every_plan_but_a_light_one(self):
        # Not package-scoped (its suites read scripts/, tests/, services/,
        # migrations/ and three binaries), so a docs or Python-only change
        # runs it as one to a crate does; it ran on all of these when advisory.
        for d in (
            pr_plan(["docs/x.md"]),
            pr_plan(["scripts/lib/x.py"]),
            pr_plan(["crates/epigraph-db/src/lib.rs"]),
            pr_plan(["docs/x.md"], GITHUB_EVENT_NAME="push"),
            pr_plan(["docs/x.md"], GITHUB_HEAD_REF=self.LIGHT_HEAD, PR_LABELS=json.dumps(["ci:full"])),
        ):
            self.assertIs(d["run"]["python"], True, d["reason"])
        self.assertIs(pr_plan(["docs/x.md"], GITHUB_HEAD_REF=self.LIGHT_HEAD)["run"]["python"], False)

    def test_a_failed_or_cancelled_python_job_fails_the_gate(self):
        for d in (pr_plan(["docs/x.md"]), pr_plan(["docs/x.md"], GITHUB_EVENT_NAME="push")):
            self.assertEqual(ts.gate(self.needs(d, "success")), [], d["mode"])
            for result in ("failure", "cancelled", "skipped"):
                problems = ts.gate(self.needs(d, result))
                self.assertEqual(len(problems), 1, (d["mode"], result))
                self.assertTrue(problems[0].startswith("python: "), problems)

    def test_a_light_run_needs_the_python_job_skipped(self):
        d = pr_plan(["docs/x.md"], GITHUB_HEAD_REF=self.LIGHT_HEAD)
        self.assertEqual(ts.gate(self.needs(d, "skipped")), [])
        self.assertTrue(ts.gate(self.needs(d, "failure")))


class RunnerSwitch(unittest.TestCase):
    REPO = "epigraph-io/epigraph"
    SELF = '["self-hosted", "linux", "epigraph-shard"]'

    def test_unset_variable_means_github_hosted(self):
        self.assertEqual(ts.shard_runner("pull_request", self.REPO, self.REPO, ""), ("ubuntu-latest", None))
        self.assertEqual(ts.shard_runner("push", "", self.REPO, ""), ("ubuntu-latest", None))

    def test_same_repository_pull_request_uses_the_variable(self):
        runs_on, warning = ts.shard_runner("pull_request", self.REPO, self.REPO, self.SELF)
        self.assertEqual(runs_on, ["self-hosted", "linux", "epigraph-shard"])
        self.assertIsNone(warning)

    def test_fork_pull_request_never_gets_a_self_hosted_runner(self):
        for head in ("someone/epigraph", "epigraph-io/epigraph-fork", "EPIGRAPH-IO/EPIGRAPH", "", None):
            runs_on, _ = ts.shard_runner("pull_request", head, self.REPO, self.SELF)
            self.assertEqual(runs_on, "ubuntu-latest", head)

    def test_fork_guard_holds_for_every_runs_on_shape(self):
        for raw in ('"self-hosted"', '{"group": "aws-lanes"}', '{"group": "g", "labels": ["x"]}'):
            self.assertEqual(ts.shard_runner("pull_request", "x/y", self.REPO, raw)[0], "ubuntu-latest", raw)
            self.assertNotEqual(ts.shard_runner("push", "", self.REPO, raw)[0], "ubuntu-latest", raw)

    def test_trusted_events_use_the_variable_and_others_do_not(self):
        for event in ("push", "merge_group", "workflow_dispatch", "schedule"):
            self.assertEqual(ts.shard_runner(event, "", self.REPO, self.SELF)[0][0], "self-hosted", event)
        for event in ("pull_request_target", "issue_comment", "workflow_run"):
            self.assertEqual(ts.shard_runner(event, self.REPO, self.REPO, self.SELF)[0], "ubuntu-latest", event)

    def test_an_unusable_variable_falls_back_with_a_warning(self):
        for raw in ("self-hosted", "[]", '[""]', "{}", '{"label": "x"}', "3", '["a", 1]'):
            runs_on, warning = ts.shard_runner("push", "", self.REPO, raw)
            self.assertEqual(runs_on, "ubuntu-latest", raw)
            self.assertIsNotNone(warning, raw)

    def test_the_plan_carries_the_guarded_runner(self):
        fork = pr_plan(["docs/x.md"], HEAD_REPO="someone/epigraph", GITHUB_REPOSITORY=self.REPO, SHARD_RUNS_ON=self.SELF)
        self.assertEqual(fork["runs_on"], "ubuntu-latest")
        own = pr_plan(["docs/x.md"], HEAD_REPO=self.REPO, GITHUB_REPOSITORY=self.REPO, SHARD_RUNS_ON=self.SELF)
        self.assertEqual(own["runs_on"][0], "self-hosted")

    def test_max_parallel(self):
        self.assertEqual(ts.max_parallel(""), (256, None))
        self.assertEqual(ts.max_parallel(" 4 "), (4, None))
        for raw in ("0", "-2", "four", "2.5"):
            cap, warning = ts.max_parallel(raw)
            self.assertEqual(cap, 256, raw)
            self.assertIsNotNone(warning, raw)


class Gate(unittest.TestCase):
    def needs(self, run, **results):
        out = {"plan": {"result": "success", "outputs": {"run": json.dumps(run)}}}
        for name, result in results.items():
            out[name.replace("_", "-")] = {"result": result, "outputs": {}}
        return out

    RUN_NONE = {"test-shard": False, "test-extra": False, "lint-features": False}
    RUN_ALL = {"test-shard": True, "test-extra": True, "lint-features": True}

    def test_empty_matrix_with_skipped_jobs_passes(self):
        needs = self.needs(self.RUN_NONE, test_shard="skipped", test_extra="skipped", lint_features="skipped")
        self.assertEqual(ts.gate(needs), [])

    def test_all_requested_and_successful_passes(self):
        needs = self.needs(self.RUN_ALL, test_shard="success", test_extra="success", lint_features="success")
        self.assertEqual(ts.gate(needs), [])

    def test_a_requested_job_that_was_skipped_fails(self):
        needs = self.needs(self.RUN_ALL, test_shard="skipped", test_extra="success", lint_features="success")
        self.assertEqual(len(ts.gate(needs)), 1)

    def test_a_failure_or_cancellation_fails(self):
        for result in ("failure", "cancelled"):
            needs = self.needs(self.RUN_ALL, test_shard=result, test_extra="success", lint_features="success")
            self.assertTrue(ts.gate(needs), result)

    def test_a_skipped_job_that_ran_and_failed_fails(self):
        needs = self.needs(self.RUN_NONE, test_shard="failure", test_extra="skipped", lint_features="skipped")
        self.assertTrue(ts.gate(needs))

    def test_nothing_passes_without_a_successful_plan(self):
        for plan in ({"result": "failure", "outputs": {}}, {"result": "success", "outputs": {}}):
            needs = {"plan": plan, "test-shard": {"result": "skipped"}}
            self.assertTrue(ts.gate(needs), plan)
        self.assertTrue(ts.gate({"test-shard": {"result": "success"}}))

    def test_a_job_the_plan_does_not_gate_must_succeed(self):
        needs = self.needs(self.RUN_NONE, test_shard="skipped", something_new="skipped")
        self.assertTrue(ts.gate(needs))

    def test_the_commit_message_lint_must_succeed(self):
        # Outside the plan's run flags: a failed lint fails the gate, a
        # successful one passes it, whatever the plan ran.
        for run in (self.RUN_NONE, self.RUN_ALL):
            ran = "success" if run is self.RUN_ALL else "skipped"
            for lint, ok in (("success", True), ("failure", False), ("cancelled", False), ("skipped", False)):
                needs = self.needs(run, test_shard=ran, test_extra=ran, lint_features=ran)
                needs["commit-message-lint"] = {"result": lint, "outputs": {}}
                self.assertEqual(ts.gate(needs) == [], ok, (run, lint))


class Workflow(unittest.TestCase):
    """The job graph in ci.yml that the planner's outputs drive."""

    @classmethod
    def setUpClass(cls):
        import yaml  # the `plan` job installs it when the image lacks it

        with open(WORKFLOW) as fh:
            cls.text = fh.read()
        cls.ci = yaml.safe_load(cls.text)
        cls.jobs = cls.ci["jobs"]

    def test_shards_run_on_the_planner_runner_only(self):
        self.assertEqual(
            self.jobs["test-shard"]["runs-on"],
            "${{ (github.event_name == 'pull_request' && "
            "github.event.pull_request.head.repo.full_name != github.repository) "
            "&& 'ubuntu-latest' || fromJSON(needs.plan.outputs.runs_on) }}",
        )
        # The variable reaches the planner and nothing else: an expression that
        # read it directly would bypass the fork guard. This pins THIS
        # workflow only; a fork's PR runs its own edited copy, so the guard is
        # defence in depth, not the boundary (see ci.yml SELF-HOSTED SHARD
        # RUNNERS).
        self.assertEqual(self.text.count("vars.SHARD_RUNS_ON"), 1)
        step = [s for s in self.jobs["plan"]["steps"] if s.get("id") == "plan"][0]
        self.assertEqual(step["env"]["SHARD_RUNS_ON"], "${{ vars.SHARD_RUNS_ON }}")
        self.assertEqual(step["env"]["HEAD_REPO"], "${{ github.event.pull_request.head.repo.full_name }}")
        for name, job in self.jobs.items():
            if name != "test-shard":
                self.assertNotIn("needs.plan.outputs.runs_on", json.dumps(job.get("runs-on")), name)

    def test_shard_matrix_cap_and_skip_come_from_the_plan(self):
        shard = self.jobs["test-shard"]
        self.assertEqual(shard["needs"], "plan")
        self.assertEqual(shard["strategy"]["matrix"], "${{ fromJSON(needs.plan.outputs.matrix) }}")
        self.assertEqual(shard["strategy"]["max-parallel"], "${{ fromJSON(needs.plan.outputs.max_parallel) }}")
        self.assertFalse(shard["strategy"]["fail-fast"])
        self.assertEqual(shard["if"], "${{ fromJSON(needs.plan.outputs.run)['test-shard'] }}")

    def test_gated_jobs_follow_their_run_flag(self):
        for job in tuple(ts.EXTRA_JOBS) + ts.NON_LIGHT_JOBS:
            self.assertEqual(self.jobs[job]["needs"], "plan", job)
            self.assertEqual(self.jobs[job]["if"], "${{ fromJSON(needs.plan.outputs.run)['%s'] }}" % job, job)

    def test_gated_jobs_test_only_their_listed_packages(self):
        import re

        # The test and lint commands; `cargo build -p epigraph-api --bin
        # epigraph-migrate` is how every database job migrates, not a test of
        # epigraph-api.
        for job, packages in ts.EXTRA_JOBS.items():
            runs = " ".join(
                line
                for s in self.jobs[job]["steps"]
                for line in s.get("run", "").splitlines()
                if line.lstrip().startswith(("cargo test", "cargo clippy", "cargo check"))
            )
            named = set(re.findall(r"(?<![\w-])-p\s+([a-z][a-z0-9-]*)", runs))
            self.assertTrue(named, job)
            self.assertLessEqual(named, set(packages), job)

    def test_the_gate_needs_plan_and_every_blocking_test_job(self):
        gate = self.jobs["test"]
        self.assertEqual(gate["if"], "${{ !cancelled() }}")
        # commit-message-lint is in it so that the required `test` check
        # blocks a merge on an error-class message finding (backlog ad3001f9),
        # and `python` so that it blocks one on a red Python suite (backlog
        # 4ea6edba); `lint`, `secrets` and `kanban` likewise (backlog
        # 360374dc). Everything but the advisory jobs is in it, so a new
        # blocking job cannot be left out unnoticed.
        advisory = {n for n, j in self.jobs.items() if j.get("continue-on-error") is True}
        self.assertEqual(advisory, {"audit", "layout-digest-arm64"})
        self.assertEqual(set(gate["needs"]), set(self.jobs) - advisory - {"test"})
        # These run on every event (no `if:`), so the gate's "a job the plan
        # does not gate must succeed" rule applies to them.
        for job in ("commit-message-lint", "lint", "secrets"):
            self.assertNotIn("if", self.jobs[job], job)
            self.assertNotIn("needs", self.jobs[job], job)
        run = " ".join(s.get("run", "") for s in gate["steps"])
        self.assertIn("test-shard.py gate", run)
        env = [s for s in gate["steps"] if "run" in s][0]["env"]
        self.assertEqual(env["NEEDS"], "${{ toJSON(needs) }}")

    def test_any_blocking_job_that_fails_fails_the_gate(self):
        # ci.yml's job graph run through the gate, on a full, an affected and
        # a light plan: green when every job did what the plan asked, red when
        # any single blocking one (a secret scan finding, a clippy error)
        # failed. The gate sees only the jobs in its `needs`, as on GitHub.
        blocking = [n for n, j in self.jobs.items() if n != "test" and j.get("continue-on-error") is not True]
        self.assertIn("secrets", blocking)

        def verdict(results):
            return ts.gate({n: results[n] for n in self.jobs["test"]["needs"]})

        light = {"GITHUB_HEAD_REF": LightPlan.LIGHT_HEAD}
        for env in ({"GITHUB_EVENT_NAME": "push"}, {}, light):
            d = pr_plan(["crates/epigraph-api/src/lib.rs"], **env)
            green = {n: {"result": "success" if d["run"].get(n, True) else "skipped"} for n in blocking}
            green["plan"]["outputs"] = {"run": json.dumps(d["run"])}
            self.assertEqual(verdict(green), [], d["mode"])
            for job in blocking:
                for result in ("failure", "cancelled"):
                    red = {**green, job: {**green[job], "result": result}}
                    self.assertTrue(verdict(red), (d["mode"], job, result))

    def test_a_light_run_never_reports_as_the_required_check(self):
        # Main's branch rule requires the check named `test`. Only the gate
        # job may carry that name, and in a light run it carries another one.
        self.assertEqual(
            self.jobs["test"]["name"],
            "${{ needs.plan.outputs.mode == 'light' && 'test (light plan)' || 'test' }}",
        )
        for name, job in self.jobs.items():
            if name != "test":
                self.assertNotEqual(job.get("name", name).strip().lower(), "test", name)
        # The name reads the plan's `mode` output, which is `light` for these
        # heads whatever the pull request's base is.
        for base in ("main", "integration/x", ""):
            d = pr_plan(["docs/x.md"], GITHUB_HEAD_REF=LightPlan.LIGHT_HEAD, GITHUB_BASE_REF=base)
            self.assertEqual(d["mode"], "light", base)

    def test_the_python_job_is_a_gate_not_advisory(self):
        # Promoted from advisory once it was green on main (backlog 4ea6edba):
        # a failure must fail the job, so `test` (which needs it) fails too.
        python = self.jobs["python"]
        self.assertNotIn("continue-on-error", python)
        self.assertNotIn("advisory", python["name"].lower())
        self.assertEqual(python["needs"], "plan")

    def test_advisory_jobs_are_named_so_and_never_gate(self):
        # continue-on-error turns a failure into a green job, so a job that
        # has it must say "(advisory)" in its check name and must not be one
        # the gate needs (the gate would read its `success` as a pass), and a
        # job named advisory must have it.
        gate_needs = set(self.jobs["test"]["needs"])
        for name, job in self.jobs.items():
            advisory = job.get("continue-on-error") is True
            self.assertEqual(advisory, "(advisory)" in job.get("name", ""), name)
            if advisory:
                self.assertNotIn(name, gate_needs, name)

    def deny_workflow(self):
        import yaml

        with open(os.path.join(os.path.dirname(WORKFLOW), "deny.yml")) as fh:
            return yaml.safe_load(fh)

    def test_cargo_deny_is_an_advisory_licence_duplicate_and_source_check(self):
        # Ruling on backlog 4ea6edba: cargo-deny is added as ADVISORY; cargo
        # audit stays the advisory check (so cargo-deny does not run its
        # `advisories` check, which would be a second copy of that signal).
        import re

        wf = self.deny_workflow()
        [deny] = wf["jobs"].values()
        self.assertIs(deny["continue-on-error"], True)
        # The staging selector reads a check as advisory by its name.
        self.assertIn("(advisory)", deny["name"])
        self.assertIsInstance(deny.get("timeout-minutes"), int)
        self.assertEqual(wf["permissions"], {"contents": "read"})
        runs = [s.get("run", "") for s in deny["steps"]]
        install = [r for r in runs if "cargo install cargo-deny" in r]
        self.assertEqual(len(install), 1, runs)
        # From source (no extra prebuilt-binary action), locked, and pinned
        # so a cargo-deny release cannot change the policy's meaning unseen.
        self.assertIn("--locked", install[0])
        self.assertRegex(install[0], r"--version\s+=?\d+\.\d+\.\d+\b")
        [check] = [r for r in runs if re.search(r"\bcargo deny\b", r)]
        checks = set(check.split("check", 1)[1].split())
        self.assertEqual(checks, {"licenses", "bans", "sources"}, check)
        self.assertIn("--locked", check)

    def test_cargo_deny_runs_on_every_change_to_what_it_checks(self):
        # Path-filtered like msrv.yml: a pull request or a push to main that
        # changes a manifest, the lockfile or the policy must start it, and
        # both events must watch the same paths.
        wf = self.deny_workflow()
        on = wf.get("on", wf.get(True))  # PyYAML reads a bare `on` key as True
        self.assertEqual(on["push"]["branches"], ["main"])
        paths = set(on["pull_request"]["paths"])
        self.assertEqual(set(on["push"]["paths"]), paths)
        self.assertLessEqual({"Cargo.lock", "**/Cargo.toml", "deny.toml", ".github/workflows/deny.yml"}, paths)
        # Off on the burndown's light heads unless labelled, as msrv.yml is.
        [deny] = wf["jobs"].values()
        self.assertIn("!startsWith(github.head_ref, 'fix/triage-')", deny["if"])
        self.assertIn("'ci:full'", deny["if"])

    def test_ci_yml_does_not_run_cargo_deny(self):
        # cargo-deny lives in deny.yml, not here: the local CI runner reads
        # ci.yml step by step and stops (exit 4) on any step it has not
        # classified, so a cargo-deny job in this file would stop the local
        # and staging gates on every tree that carries it.
        for name, job in self.jobs.items():
            for step in job.get("steps", []):
                self.assertNotRegex(step.get("run", ""), r"\bcargo[ -]deny\b", name)

    def test_deny_toml_states_the_licence_and_duplicate_policy(self):
        import tomllib

        with open(os.path.join(HERE, "..", "..", "..", "deny.toml"), "rb") as fh:
            deny = tomllib.load(fh)
        self.assertNotIn("advisories", deny)  # cargo audit's (.cargo/audit.toml)
        allow = deny["licenses"]["allow"]
        self.assertTrue(allow)
        self.assertEqual(len(allow), len(set(allow)))
        # The workspace's own licence; and no strong-copyleft licence is
        # allowed workspace-wide (a weak-copyleft one only by named exception).
        self.assertIn("Apache-2.0", allow)
        for licence in allow:
            self.assertNotRegex(licence, r"^(A?GPL|LGPL|MPL|EUPL|CDDL|EPL|OSL|SSPL)", licence)
        for exc in deny["licenses"].get("exceptions", []):
            self.assertTrue(exc["crate"] and exc["allow"], exc)
        # An unpublished workspace crate (publish = false) has no licence to check.
        self.assertIs(deny["licenses"]["private"]["ignore"], True)
        # Duplicates are made visible, not blocking: the advisory job stays
        # green on today's tree and lists every duplicated crate.
        self.assertEqual(deny["bans"]["multiple-versions"], "warn")
        self.assertEqual(deny["sources"]["unknown-registry"], "deny")
        self.assertEqual(deny["sources"]["unknown-git"], "deny")

    # The jobs a light plan (fix/triage-* heads) keeps. Every other job of
    # ci.yml must be turned off by the plan: a run flag, or `mode`.
    LIGHT_KEEPS = {"plan", "test-shard", "test", "lint", "secrets", "commit-message-lint"}
    LIGHT_IF = "${{ !cancelled() && needs.plan.outputs.mode != 'light' }}"

    def test_a_light_plan_turns_off_every_job_it_does_not_keep(self):
        for name, job in self.jobs.items():
            if name in self.LIGHT_KEEPS:
                self.assertNotIn("outputs.mode", json.dumps(job.get("if", "")), name)
                continue
            if name in ts.EXTRA_JOBS or name in ts.NON_LIGHT_JOBS:
                continue  # their run flag; LightPlan pins it off
            self.assertEqual(job.get("needs"), "plan", name)
            self.assertEqual(job.get("if"), self.LIGHT_IF, name)
        self.assertEqual(self.jobs["plan"]["outputs"]["mode"], "${{ steps.plan.outputs.mode }}")

    def msrv_jobs(self):
        import yaml

        with open(os.path.join(os.path.dirname(WORKFLOW), "msrv.yml")) as fh:
            return yaml.safe_load(fh)["jobs"]

    def test_msrv_is_skipped_on_light_heads_unless_labelled(self):
        jobs = self.msrv_jobs()
        self.assertEqual(set(jobs), {"check", "msrv"})
        for name, job in jobs.items():
            self.assertIn("!startsWith(github.head_ref, 'fix/triage-')", job["if"], name)
            self.assertIn("'ci:full'", job["if"], name)
        self.assertEqual(ts.LIGHT_BRANCHES, ("fix/triage-*",))

    def test_msrv_legs_leave_no_package_out(self):
        import tomllib

        check = self.msrv_jobs()["check"]
        self.assertIs(check["strategy"]["fail-fast"], False)
        legs = {leg["leg"]: leg["args"].split() for leg in check["strategy"]["matrix"]["include"]}
        self.assertEqual(set(legs), {"db-mcp", "rest", "api-features", "cli-features"})
        # `rest` is the workspace without exactly the packages `db-mcp` names.
        named = legs["db-mcp"]
        self.assertEqual(set(named[0::2]), {"-p"})
        packages = named[1::2]
        excluded = [word for package in packages for word in ("--exclude", package)]
        self.assertEqual(legs["rest"], ["--workspace", *excluded])
        self.assertEqual(legs["api-features"], ["-p", "epigraph-api", "--features", "genai,tls"])
        self.assertEqual(legs["cli-features"], ["-p", "epigraph-cli", "--features", "genai"])
        # cargo leaves out, without a word, a target whose required-features are
        # off. A named package has only its own default features to rely on, so
        # it must have no such target; one that gains some moves to `rest`.
        crates = os.path.join(HERE, "..", "..", "..", "crates")
        for package in packages:
            with open(os.path.join(crates, package, "Cargo.toml"), "rb") as fh:
                manifest = tomllib.load(fh)
            self.assertEqual(manifest["package"]["name"], package)
            for kind in ("bin", "test", "example", "bench"):
                for target in manifest.get(kind, []):
                    self.assertNotIn("required-features", target, f"{package}: {target.get('name')}")
        [run] = [s["run"] for s in check["steps"] if "$ARGS" in s.get("run", "")]
        self.assertIn('cargo "+$MSRV" check $ARGS --all-targets --locked', run)

    def test_msrv_summary_is_red_unless_every_leg_succeeded(self):
        import subprocess

        jobs = self.msrv_jobs()
        summary = jobs["msrv"]
        self.assertEqual(summary["name"], "Build on the declared rust-version")
        self.assertEqual(summary["needs"], "check")
        # Without a status function a failed leg would skip this job, and a
        # skipped check reads as a pass.
        self.assertIn("!cancelled()", summary["if"])
        self.assertNotIn("continue-on-error", jobs["check"])
        [step] = summary["steps"]
        self.assertEqual(step["env"], {"RESULT": "${{ needs.check.result }}"})
        for result in ("success", "failure", "cancelled", "skipped", ""):
            code = subprocess.run(
                ["bash", "-e", "-c", step["run"]],
                env={**os.environ, "RESULT": result},
                capture_output=True,
            ).returncode
            self.assertEqual(code == 0, result == "success", result)

    def test_plan_outputs_are_the_ones_the_jobs_read(self):
        outputs = set(self.jobs["plan"]["outputs"])
        used = set(__import__("re").findall(r"needs\.plan\.outputs\.(\w+)", self.text))
        self.assertLessEqual(used, outputs)

    def test_plan_can_diff_a_pull_request_and_still_checks_the_full_plan(self):
        steps = self.jobs["plan"]["steps"]
        checkout = [s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@")][0]
        self.assertGreaterEqual(checkout["with"]["fetch-depth"], 2)
        runs = [s.get("run", "") for s in steps]
        self.assertTrue(any(r.strip() == "python3 .github/scripts/test-shard.py check" for r in runs))
        self.assertTrue(any("unittest discover -s .github/scripts/tests" in r for r in runs))
        self.assertTrue(any("DIFF_BASE=HEAD^1" in r and "ci-plan" in r for r in runs))

    def test_machine_altering_steps_are_github_hosted_only(self):
        for step in self.jobs["test-shard"]["steps"]:
            run = step.get("run", "")
            if "rm -rf" in run:
                self.assertEqual(step.get("if"), "runner.environment == 'github-hosted'", step.get("name"))
            if "apt-get install" in run:
                self.assertIn("command -v mold", run, step.get("name"))

    def test_source_scans_shard_has_its_own_test_step(self):
        steps = {s.get("name"): s for s in self.jobs["test-shard"]["steps"]}
        self.assertEqual(steps["Test"]["if"], "matrix.shard != 'source-scans'")
        self.assertEqual(steps["Test (source scans)"]["if"], "matrix.shard == '%s'" % ts.SCANS)
        self.assertIn("scan-args", steps["Test (source scans)"]["run"])

    def run_step(self, name, env):
        """Run a test-shard step's body under bash -eo pipefail, as the local
        gate does (it ignores `if:`), with a fake `cargo` that logs its
        arguments and, like a test that spawns a child, reads its stdin.
        Returns the logged invocations."""
        import subprocess

        step = [s for s in self.jobs["test-shard"]["steps"] if s.get("name") == name][0]
        root = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "log")
            fake = os.path.join(tmp, "cargo")
            with open(fake, "w") as fh:
                fh.write('#!/bin/sh\ncat > /dev/null\necho "$*" >> "%s"\n' % log)
            os.chmod(fake, 0o755)
            full = dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"], **env)
            out = subprocess.run(
                ["bash", "-eo", "pipefail", "-c", step["run"]],
                cwd=root,
                env=full,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(out.returncode, 0, out.stderr)
            if not os.path.exists(log):
                return []
            with open(log) as fh:
                return fh.read().splitlines()

    def test_each_test_step_is_a_no_op_on_the_other_steps_shard(self):
        self.assertEqual(self.run_step("Test", {"SHARD": ts.SCANS, "THREADS": "1"}), [])
        # The literal a runner without the matrix context would pass.
        for shard in (sorted(shards_of("epigraph-db"))[0], "${{ matrix.shard }}"):
            env = {"SHARD": shard, "TARGETS": "${{ matrix.targets }}"}
            self.assertEqual(self.run_step("Test (source scans)", env), [], shard)

    def test_source_scans_runs_every_invocation_even_if_a_test_reads_stdin(self):
        targets = json.dumps({"epigraph-db": ["a", "b"], "epigraph-cli": ["c"]})
        calls = self.run_step("Test (source scans)", {"SHARD": ts.SCANS, "TARGETS": targets})
        self.assertEqual(len(calls), 2, calls)
        self.assertTrue(calls[0].startswith("test --locked --no-fail-fast -p epigraph-cli --test c"), calls)
        self.assertIn("-p epigraph-db --test a --test b -- --test-threads=4", calls[1])


if __name__ == "__main__":
    unittest.main()

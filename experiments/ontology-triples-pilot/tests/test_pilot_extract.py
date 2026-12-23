"""Tests for the offline ontology-triples pilot extractor (pilot_extract.py).

Run: python3 -m unittest discover -s experiments/ontology-triples-pilot/tests

Offline: the extractor is tests/fixtures/fake_extractor.py, a stand-in for
`claude -p`, and the corpus is the 5-line synthetic fixture. Nothing here
needs the claude CLI, a network or an EpiGraph API.
"""
import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PILOT = os.path.dirname(HERE)
SCRIPT = os.path.join(PILOT, "pilot_extract.py")
FIXTURES = os.path.join(HERE, "fixtures")
CORPUS = os.path.join(FIXTURES, "synthetic_corpus.jsonl")
FAKE = os.path.join(FIXTURES, "fake_extractor.py")

sys.path.insert(0, PILOT)

import pilot_extract as pe  # noqa: E402

EXPECTED_WHITELIST = {
    "employed_by": ({"Person"}, {"Organization"}, False),
    "member_of": ({"Person", "Organization"}, {"Organization"}, False),
    "founded": ({"Person", "Organization"}, {"Organization"}, False),
    "collaborates_with": ({"Person", "Organization"}, {"Person", "Organization"}, True),
    "advises": ({"Person"}, {"Person", "Organization"}, False),
    "funded_by": ({"Person", "Organization"}, {"Organization", "Person"}, False),
    "affiliated_with": ({"Person"}, {"Organization"}, False),
}


def t(subj, stype, pred, obj, otype, span="x"):
    return {
        "subject": {"name": subj, "type_top": stype},
        "predicate": pred,
        "object": {"name": obj, "type_top": otype},
        "span": span,
    }


def run_script(*args, env=None, script=SCRIPT):
    return subprocess.run(
        [sys.executable, script, *args],
        capture_output=True, text=True, env=env, timeout=120,
    )


class WhitelistTest(unittest.TestCase):
    def test_the_parsed_whitelist_is_exactly_predicates_md(self):
        wl = pe.load_whitelist()
        got = {
            name: (set(p.subject_types), set(p.object_types), p.same_type)
            for name, p in wl.items()
        }
        self.assertEqual(got, EXPECTED_WHITELIST)

    def test_every_whitelist_type_is_a_type_top_check_value(self):
        self.assertEqual(len(pe.TYPE_TOP_VALUES), 14)
        for p in pe.load_whitelist().values():
            self.assertLessEqual(set(p.subject_types) | set(p.object_types), pe.TYPE_TOP_VALUES)

    def test_the_canonicalizer_maps_only_onto_the_list(self):
        wl = pe.load_whitelist()
        for surface, canonical in pe.PREDICATE_SYNONYMS.items():
            self.assertIn(canonical, wl, surface)
        # An off-list surface stays off-list: no fallback such as related_to.
        self.assertEqual(pe.canonical_predicate("related to"), "related_to")
        self.assertNotIn("related_to", wl)
        self.assertEqual(pe.canonical_predicate("Works For"), "employed_by")
        self.assertEqual(pe.canonical_predicate("employed-by"), "employed_by")


class RejectionRuleTest(unittest.TestCase):
    def setUp(self):
        self.wl = pe.load_whitelist()

    def check(self, triple):
        return pe.check_triple(triple, self.wl)

    def test_a_listed_predicate_with_listed_types_is_accepted_under_its_canonical_name(self):
        ok, reason, pred = self.check(t("A B", "Person", "works for", "C D", "Organization"))
        self.assertEqual((ok, reason, pred), (True, None, "employed_by"))

    def test_an_off_list_predicate_is_dropped(self):
        ok, reason, _ = self.check(t("A", "Person", "co-led", "B", "Concept"))
        self.assertEqual((ok, reason), (False, "off_whitelist_predicate"))

    def test_a_type_the_predicate_does_not_allow_is_dropped(self):
        ok, reason, _ = self.check(t("A", "Organization", "employed_by", "B", "Organization"))
        self.assertEqual((ok, reason), (False, "type_not_allowed"))
        ok, reason, _ = self.check(t("A", "Person", "employed_by", "B", "Location"))
        self.assertEqual((ok, reason), (False, "type_not_allowed"))

    def test_a_type_outside_the_check_constraint_is_dropped(self):
        ok, reason, _ = self.check(t("A", "Organization", "founded", "B", "Company"))
        self.assertEqual((ok, reason), (False, "type_top_invalid"))

    def test_a_literal_object_is_dropped(self):
        triple = {"subject": {"name": "A", "type_top": "Person"}, "predicate": "employed_by",
                  "object": {"literal": 12}, "span": "x"}
        ok, reason, _ = self.check(triple)
        self.assertEqual((ok, reason), (False, "literal_object"))
        triple["object"] = "Halvren Optics"
        ok, reason, _ = self.check(triple)
        self.assertEqual((ok, reason), (False, "literal_object"))

    def test_collaborates_with_needs_the_same_type_on_both_sides(self):
        ok, reason, _ = self.check(t("A", "Person", "collaborates_with", "B", "Organization"))
        self.assertEqual((ok, reason), (False, "type_not_allowed"))
        ok, _, _ = self.check(t("A", "Organization", "collaborates_with", "B", "Organization"))
        self.assertTrue(ok)

    def test_a_malformed_triple_is_dropped(self):
        ok, reason, _ = self.check({"subject": "A", "predicate": "employed_by"})
        self.assertEqual((ok, reason), (False, "malformed"))
        ok, reason, _ = self.check(t("", "Person", "employed_by", "B", "Organization"))
        self.assertEqual((ok, reason), (False, "malformed"))


class ResolutionTest(unittest.TestCase):
    def test_normalisation_drops_honorifics_case_and_punctuation(self):
        self.assertEqual(pe.normalize_name("Dr. Mira  Kestrel"), pe.normalize_name("mira kestrel"))
        self.assertEqual(pe.normalize_name("The Quellmark Institute"),
                         pe.normalize_name("Quellmark Institute"))

    def test_alias_rules_merge_suffixes_and_unique_acronyms_only(self):
        idx = pe.EntityIndex()
        names = ["Halvren Optics", "Halvren Optics Inc.", "Quillmere Ventures", "QV",
                 "Brivane Photonics Consortium", "Bright Pine Corp", "BPC"]
        ids = idx.resolve_all([(n, "Organization") for n in names])
        self.assertEqual(ids["Halvren Optics"], ids["Halvren Optics Inc."])
        self.assertEqual(ids["Quillmere Ventures"], ids["QV"])
        # BPC is the initials of two names: ambiguous, so it is its own entity.
        self.assertNotEqual(ids["BPC"], ids["Brivane Photonics Consortium"])
        self.assertNotEqual(ids["BPC"], ids["Bright Pine Corp"])
        self.assertNotEqual(ids["Brivane Photonics Consortium"], ids["Bright Pine Corp"])

    def test_resolution_does_not_depend_on_input_order(self):
        a = pe.EntityIndex().resolve_all([("QV", "Organization"),
                                          ("Quillmere Ventures", "Organization")])
        self.assertEqual(a["QV"], a["Quillmere Ventures"])

    def test_a_symmetric_triple_is_written_in_entity_id_order(self):
        wl = pe.load_whitelist()
        k1 = pe.triple_key("E2", "collaborates_with", "E1", wl)
        k2 = pe.triple_key("E1", "collaborates_with", "E2", wl)
        self.assertEqual(k1, k2)
        self.assertEqual(k1, ("E1", "collaborates_with", "E2"))
        self.assertNotEqual(pe.triple_key("E2", "advises", "E1", wl),
                            pe.triple_key("E1", "advises", "E2", wl))


class EndToEndTest(unittest.TestCase):
    """The script over the 5-line synthetic corpus with the fake extractor."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = os.path.join(cls.tmp.name, "out")
        cls.log = os.path.join(cls.tmp.name, "extractor.log")
        env = dict(os.environ, FAKE_EXTRACTOR_LOG=cls.log)
        cls.proc = run_script("--corpus", CORPUS, "--out", cls.out,
                              "--extractor-command", f"{sys.executable} {FAKE}", env=env)
        with open(os.path.join(cls.out, "report.json")) as f:
            cls.report = json.load(f)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_it_exits_zero_and_calls_the_extractor_once_per_claim(self):
        self.assertEqual(self.proc.returncode, 0, self.proc.stderr)
        with open(self.log) as f:
            self.assertEqual(len(f.read().splitlines()), 5)

    def test_the_report_carries_corpus_size_and_prompt_version(self):
        r = self.report
        self.assertEqual(r["corpus_size"], 5)
        self.assertEqual(r["claims_extracted"], 5)
        self.assertEqual(r["extractor_failures"], 0)
        self.assertRegex(r["prompt_version"], r"^pilot-v\d+\+[0-9a-f]{12}$")
        self.assertEqual(r["prompt_version"], pe.prompt_version(pe.load_whitelist()))

    def test_g2_counts_raw_predicates_and_drops_per_reason(self):
        g2 = self.report["G2"]
        self.assertEqual(g2["raw_triples"], 10)
        self.assertEqual(g2["distinct_raw_predicates"], 9)
        self.assertEqual(g2["accepted_triples"], 6)
        self.assertEqual(g2["dropped"], {"off_whitelist_predicate": 1, "literal_object": 1,
                                         "type_not_allowed": 1, "type_top_invalid": 1})
        self.assertAlmostEqual(g2["on_whitelist_share"], 0.8)
        self.assertAlmostEqual(g2["accepted_share"], 0.6)
        self.assertEqual(g2["accepted_predicates_off_whitelist"], 0)
        self.assertEqual(g2["distinct_accepted_predicates"], 3)
        self.assertEqual(g2["baseline"], {"distinct_predicates": 309, "triples": 434})

    def test_g3_checks_the_type_constraint_and_one_type_per_surface_form(self):
        g3 = self.report["G3"]
        self.assertEqual(g3["surface_forms"], 9)
        self.assertEqual(g3["surface_forms_with_one_type"], 8)
        self.assertEqual(g3["mentions_with_invalid_type_top"], 1)
        self.assertFalse(g3["pass"])
        self.assertEqual(g3["accepted"]["surface_forms_with_one_type"],
                         g3["accepted"]["surface_forms"])

    def test_g1_resolves_both_reworded_restatements_to_the_same_entities(self):
        g1 = self.report["G1"]
        self.assertEqual(g1["restatement_pairs"], 2)
        self.assertEqual(g1["pairs_with_triples_on_both_sides"], 2)
        self.assertEqual(g1["same_entity_set"], 2)
        self.assertEqual(g1["same_triple_set"], 2)
        self.assertAlmostEqual(g1["share_same_entities"], 1.0)
        self.assertAlmostEqual(g1["baseline_share"], 0.002)

    def test_g2_fails_below_its_on_whitelist_threshold(self):
        # 8 of 10 extracted triples are on the whitelist: under the 0.90
        # default, G2 fails even though every KEPT triple is on the list.
        g2 = self.report["G2"]
        self.assertEqual(g2["min_on_whitelist_share"], pe.DEFAULT_G2_MIN_ON_WHITELIST_SHARE)
        self.assertEqual(g2["accepted_predicates_off_whitelist"], 0)
        self.assertTrue(self.report["run"]["valid"])
        self.assertFalse(g2["pass"])
        with open(os.path.join(self.out, "aggregate.md")) as f:
            self.assertIn("on-whitelist share >= 90.00%) | no |", f.read())

    def test_only_spans_found_verbatim_in_the_claim_count_as_verified(self):
        # 6 kept triples; the QV one's span is not in its claim.
        self.assertAlmostEqual(self.report["accepted_with_verified_span_share"], 5 / 6)

    def test_entities_and_triples_are_deduplicated(self):
        self.assertEqual(self.report["entities"], 6)
        self.assertEqual(self.report["distinct_accepted_triples"], 3)

    def test_raw_outputs_go_only_to_out(self):
        self.assertEqual(sorted(os.listdir(self.out)),
                         ["aggregate.md", "entities.json", "report.json", "triples.jsonl"])
        with open(os.path.join(self.out, "triples.jsonl")) as f:
            rows = [json.loads(line) for line in f]
        self.assertEqual([r["claim_id"] for r in rows], ["c1", "c2", "c3", "c4", "c5"])

    def test_the_aggregate_files_hold_no_claim_text_names_or_ids(self):
        with open(CORPUS) as f:
            corpus = [json.loads(line) for line in f]
        with open(os.path.join(self.out, "aggregate.md")) as f:
            md = f.read()
        with open(os.path.join(self.out, "report.json")) as f:
            report = f.read()
        words = {"Mira", "Kestrel", "Halvren", "Ilsa", "Morrow", "Tanaka", "Vantrell",
                 "Quillmere", "QV", "electrolyte"}
        for blob in (md, report):
            for w in words:
                self.assertNotIn(w, blob)
            for row in corpus:
                self.assertNotIn(row["text"], blob)
                self.assertNotIn(f'"{row["id"]}"', blob)
        self.assertIn(self.report["prompt_version"], md)


def run_report(tmp, *extra, fail=None):
    """Run the script over the synthetic corpus; return (returncode, report)."""
    out = os.path.join(tmp, "out")
    env = dict(os.environ)
    if fail:
        env["FAKE_EXTRACTOR_FAIL"] = fail
    proc = run_script("--corpus", CORPUS, "--out", out,
                      "--extractor-command", f"{sys.executable} {FAKE}", *extra, env=env)
    with open(os.path.join(out, "report.json")) as f:
        return proc.returncode, json.load(f)


class GateTest(unittest.TestCase):
    """A gate passes only on a valid run that measured something."""

    def test_g2_passes_at_or_above_a_lower_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, report = run_report(tmp, "--g2-min-on-whitelist-share", "0.75")
        self.assertEqual(rc, 0)
        self.assertEqual(report["G2"]["min_on_whitelist_share"], 0.75)
        self.assertTrue(report["G2"]["pass"])

    def test_too_many_extractor_failures_fail_g2_and_g3(self):
        # c5 fails (1 of 5 claims, 20%). Without c5 the kept triples are
        # on-list and every surface form has one type, so both gates would
        # pass; only the run-validity rule fails them.
        args = ("--g2-min-on-whitelist-share", "0.5")
        with tempfile.TemporaryDirectory() as tmp:
            rc, report = run_report(tmp, *args, fail="Vantrell Robotics closed a seed round")
        self.assertEqual(rc, 0)
        self.assertEqual(report["extractor_failures"], 1)
        self.assertAlmostEqual(report["run"]["extractor_failure_share"], 0.2)
        self.assertFalse(report["run"]["valid"])
        self.assertFalse(report["G2"]["pass"])
        self.assertFalse(report["G3"]["pass"])
        # The same run with a failure budget that allows it: both pass.
        with tempfile.TemporaryDirectory() as tmp:
            _, report = run_report(tmp, *args, "--max-extractor-failure-share", "0.25",
                                   fail="Vantrell Robotics closed a seed round")
        self.assertTrue(report["run"]["valid"])
        self.assertTrue(report["G2"]["pass"])
        self.assertTrue(report["G3"]["pass"])

    def test_a_run_where_every_extraction_fails_passes_no_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "out")
            proc = run_script("--corpus", CORPUS, "--out", out, "--extractor-command",
                              f"{sys.executable} -c 'import sys; sys.exit(1)'",
                              "--g2-min-on-whitelist-share", "0",
                              "--max-extractor-failure-share", "1")
            with open(os.path.join(out, "report.json")) as f:
                report = json.load(f)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(report["extractor_failures"], 5)
        self.assertEqual(report["G3"]["surface_forms"], 0)
        self.assertFalse(report["G2"]["pass"])
        self.assertFalse(report["G3"]["pass"])

    def test_g3_needs_at_least_one_surface_form(self):
        self.assertFalse(pe._type_census([])["pass"])
        self.assertTrue(pe._type_census([("A B", "Person"), ("a b", "Person")])["pass"])
        self.assertFalse(pe._type_census([("A B", "Person"), ("a b", "Organization")])["pass"])


class RestatementPairTest(unittest.TestCase):
    def write_corpus(self, rows):
        tmp = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False)
        self.addCleanup(os.unlink, tmp.name)
        with tmp:
            for row in rows:
                tmp.write(json.dumps(row) + "\n")
        return tmp.name

    def test_a_line_that_restates_itself_is_refused(self):
        path = self.write_corpus([{"id": "a", "text": "x", "restates": ["a", "a"]},
                                  {"id": "b", "text": "y", "restates": "b"}])
        with self.assertRaisesRegex(ValueError, "restates itself"):
            pe.load_corpus(path)
        proc = run_script("--corpus", path, "--out", "/nonexistent-never-written",
                          "--extractor-command", f"{sys.executable} {FAKE}")
        self.assertEqual(proc.returncode, 2)
        self.assertFalse(os.path.exists("/nonexistent-never-written"))

    def test_an_unordered_pair_counts_once(self):
        path = self.write_corpus([{"id": "a", "text": "x", "restates": ["b"]},
                                  {"id": "b", "text": "y", "restates": ["a", "a"]},
                                  {"id": "c", "text": "z", "restates": "a"}])
        corpus = pe.load_corpus(path)
        self.assertEqual(pe.restatement_pairs(corpus, {"a", "b", "c"}),
                         [("a", "b"), ("a", "c")])
        # A pair with a side that is not present (e.g. cut by --limit) is skipped.
        self.assertEqual(pe.restatement_pairs(corpus, {"a", "b"}), [("a", "b")])


class SafetyTest(unittest.TestCase):
    def test_corpus_and_out_have_no_defaults(self):
        proc = run_script("--out", "/nonexistent-never-written")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--corpus", proc.stderr)
        proc = run_script("--corpus", CORPUS)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--out", proc.stderr)

    def test_an_out_dir_inside_the_repository_is_refused(self):
        # The script finds its repository by a `.git` entry above itself. Run a
        # copy inside a stand-in repository, so the result does not depend on
        # whether this checkout has one (a build host may get the tree without).
        with tempfile.TemporaryDirectory() as root:
            pilot = os.path.join(root, "experiments", "pilot")
            shutil.copytree(PILOT, pilot, ignore=shutil.ignore_patterns("__pycache__"))
            os.mkdir(os.path.join(root, ".git"))
            script = os.path.join(pilot, "pilot_extract.py")
            for target in (root, os.path.join(root, "out-must-not-exist")):
                with self.subTest(target=target):
                    before = sorted(os.listdir(root))
                    proc = run_script("--corpus", CORPUS, "--out", target,
                                      "--extractor-command", f"{sys.executable} {FAKE}",
                                      script=script)
                    self.assertEqual(proc.returncode, 2, proc.stderr)
                    self.assertIn("inside the repository", proc.stderr)
                    self.assertEqual(sorted(os.listdir(root)), before)

    def test_the_script_imports_no_http_client(self):
        with open(SCRIPT) as f:
            tree = ast.parse(f.read())
        banned = {"urllib", "http", "requests", "httpx", "aiohttp", "urllib3"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots = {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                roots = {(node.module or "").split(".")[0]}
            else:
                continue
            self.assertFalse(roots & banned, roots)

    def test_the_script_blocks_network_connections_in_its_own_process(self):
        # Run main() in a child interpreter, then try to open a TCP
        # connection there: the guard main() installs must refuse it.
        with tempfile.TemporaryDirectory() as tmp:
            probe = (
                "import socket, sys\n"
                f"sys.path.insert(0, {PILOT!r})\n"
                "import pilot_extract as pe\n"
                f"rc = pe.main(['--corpus', {CORPUS!r}, '--out', {os.path.join(tmp, 'o')!r},"
                f" '--extractor-command', {sys.executable + ' ' + FAKE!r}])\n"
                "assert rc == 0, rc\n"
                "try:\n"
                "    socket.create_connection(('127.0.0.1', 9), timeout=1)\n"
                "    print('OPEN')\n"
                "except pe.NetworkForbidden:\n"
                "    print('BLOCKED')\n"
                "except OSError as e:\n"
                "    print('NOT-BLOCKED', type(e).__name__)\n"
            )
            proc = subprocess.run([sys.executable, "-c", probe], capture_output=True,
                                  text=True, timeout=120)
        self.assertEqual(proc.stdout.strip(), "BLOCKED", proc.stderr)


if __name__ == "__main__":
    unittest.main()

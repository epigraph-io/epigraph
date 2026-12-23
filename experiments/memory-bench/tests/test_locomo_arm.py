"""Tests for the memory bench's LoCoMo arm (locomo/locomo_arm.py).

Run: python3 -m unittest discover -s experiments/memory-bench/tests

Offline: the API is tests/fake_api.py (it enforces the real routes' scopes),
both LLM calls are tests/fake_locomo_llm.py, and the dataset is
tests/fixtures/locomo_mini.json, a synthetic conversation in LoCoMo's shape.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
BENCH = os.path.dirname(HERE)
LOCOMO = os.path.join(BENCH, "locomo")
CONFIG = os.path.join(LOCOMO, "locomo-config.json")
FAKE_LLM = os.path.join(HERE, "fake_locomo_llm.py")
DATA = os.path.join(HERE, "fixtures", "locomo_mini.json")

sys.path.insert(0, HERE)
sys.path.insert(0, BENCH)
sys.path.insert(0, LOCOMO)

import epigraph_adapter as ea  # noqa: E402
import locomo_arm as la  # noqa: E402
from fake_api import FakeApi  # noqa: E402

# The fixture's first conversation: 7 dialog lines (two of them the same
# "Thanks!") over sessions 1, 2 and 10; 7 questions, 3 of them category 4.
CONV_A_LINES = 7


def load_json(path):
    with open(path) as f:
        return json.load(f)


def dump_json(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f)


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class Arm:
    """A fake API, an initialised adapter state and a test config."""

    def __init__(self, tc, per_category=2, **api_kwargs):
        self.tmp = tempfile.TemporaryDirectory()
        tc.addCleanup(self.tmp.cleanup)
        self.state = os.path.join(self.tmp.name, "state")
        os.makedirs(self.state)
        self.api = FakeApi(**api_kwargs).__enter__()
        tc.addCleanup(self.api.__exit__, None, None, None)
        bench_env = os.path.join(self.state, "bench.env")
        self.api.write_bench_env(bench_env)
        with open(CONFIG) as f:
            cfg = json.load(f)
        cmd = f"{sys.executable} {FAKE_LLM}"
        cfg["llm"]["command"] = cmd
        cfg["judge"]["command"] = cmd
        cfg["dataset"]["sha256"] = sha256(DATA)
        cfg["dataset"]["url"] = "file://" + DATA
        cfg["sample"]["questions_per_category"] = per_category
        self.cfg = cfg
        self.config = os.path.join(self.tmp.name, "config.json")
        with open(self.config, "w") as f:
            json.dump(cfg, f)
        self.out = os.path.join(self.tmp.name, "out")
        self.llm_log = os.path.join(self.tmp.name, "llm.log")
        self.env = {"FAKE_LLM_LOG": self.llm_log}
        with contextlib.redirect_stderr(io.StringIO()):
            rc = ea.main(["init", "--config", self.config, "--state-dir", self.state,
                          "--bench-env", bench_env])
        tc.assertEqual(rc, 0)
        self.group = load_json(os.path.join(self.state, ea.STATE_FILE))["group_id"]

    def run(self, phases="observe,answer,judge,score", env=None, config=None):
        old = {k: os.environ.get(k) for k in list(self.env) + list(env or {})}
        os.environ.update(self.env)
        os.environ.update(env or {})
        try:
            with contextlib.redirect_stderr(io.StringIO()) as err:
                rc = la.main(["run", "--config", config or self.config, "--state-dir",
                              self.state, "--data", DATA, "--out-dir", self.out,
                              "--phases", phases])
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.stderr = err.getvalue()
        return rc

    def rows(self, name):
        return la.read_jsonl(os.path.join(self.out, name))

    def prompts(self):
        if not os.path.exists(self.llm_log):
            return []
        with open(self.llm_log) as f:
            return [json.loads(line) for line in f]


class ObserveTest(unittest.TestCase):
    def test_one_claim_per_dialog_line_in_session_order(self):
        arm = Arm(self)
        self.assertEqual(arm.run("observe"), 0)
        mine = [c for c in arm.api.claims if c["group_id"] == arm.group]
        # Both "Thanks!" lines are claims: the line id keeps them apart under
        # the write's if_not_exists.
        self.assertEqual(len(mine), CONV_A_LINES)
        ids = [c["content"].split("] ", 1)[1].split("]")[0].lstrip("[") for c in mine]
        self.assertEqual(ids, ["D1:1", "D1:2", "D1:3", "D1:4", "D2:1", "D2:2", "D10:1"])
        first = mine[0]["content"]
        self.assertIn("1:00 pm on 3 March, 2030 | Ari: I started painting", first)
        self.assertIn("[shares a photo: a watercolour of a lighthouse]", mine[2]["content"])
        # Only the selected conversation is observed.
        self.assertFalse(any("second conversation" in c["content"] for c in arm.api.claims))
        audit = arm.rows("audit.jsonl")[-1]
        self.assertEqual((audit["observe_writes"], audit["claims_delta"]),
                         (CONV_A_LINES, CONV_A_LINES))
        self.assertTrue(audit["no_answer_phase_writes"])

    def test_re_observing_writes_nothing_new(self):
        arm = Arm(self)
        self.assertEqual(arm.run("observe"), 0)
        self.assertEqual(arm.run("observe"), 0)
        self.assertEqual(len(arm.api.claims), CONV_A_LINES)
        self.assertEqual(arm.rows("audit.jsonl")[-1]["observe_writes"], 0)


class AnswerTest(unittest.TestCase):
    def test_answer_phase_reads_with_the_read_only_token_and_writes_nothing(self):
        arm = Arm(self)
        self.assertEqual(arm.run("observe"), 0)
        log_start = len(arm.api.log)
        self.assertEqual(arm.run("answer"), 0)
        answers = arm.rows("answers.jsonl")
        # 2 per category, category 4 capped from 3; categories 1, 2, 3, 5 have 1.
        self.assertEqual(sorted(r["category"] for r in answers), [1, 2, 3, 4, 4, 5])
        api_calls = [e for e in arm.api.log[log_start:] if e["path"] != "/oauth/token"]
        searches = [e for e in api_calls if e["path"] == ea.SEARCH_PATH]
        self.assertEqual(len(searches), len(answers))
        self.assertTrue(all(e["scopes"] == ["claims:read"] for e in searches))
        self.assertEqual([e for e in api_calls if e["method"] == "POST"
                          and e["path"] != ea.SEARCH_PATH and e["scopes"] == ["claims:read"]],
                         [], "only init's probe may try a write with the read token")
        self.assertEqual(len(arm.api.claims), CONV_A_LINES)
        audit = arm.rows("audit.jsonl")[-1]
        self.assertEqual(audit["answer_events"], len(answers))
        self.assertTrue(audit["no_answer_phase_writes"])
        # The model saw the memories without the scenario marker, with line ids.
        prompt = arm.prompts()[0]
        self.assertNotIn("[mb:", prompt)
        self.assertIn("- [D1:1] 1:00 pm on 3 March, 2030 | Ari:", prompt)
        self.assertIn("reply exactly: Not mentioned in the conversation.", prompt)
        self.assertEqual(answers[0]["retrieved_line_ids"][:1], ["D10:1"])

    def test_a_write_during_the_answer_phase_fails_the_run(self):
        arm = Arm(self)
        self.assertEqual(arm.run("observe"), 0)
        arm.api.write_on_search = True
        self.assertEqual(arm.run("answer"), 1)
        self.assertFalse(arm.rows("audit.jsonl")[-1]["no_answer_phase_writes"])
        self.assertEqual(arm.rows("answers.jsonl"), [])

    def test_a_write_between_questions_fails_the_run(self):
        # Each question's own before/after window sees no change, so only the
        # run-level count (claims_delta against the observe writes) catches it.
        arm = Arm(self)
        self.assertEqual(arm.run("observe"), 0)
        real = ea.answer_phase
        calls = []

        def write_after_the_first_question(*a, **kw):
            out = real(*a, **kw)
            if not calls:
                with arm.api.lock:
                    arm.api.claims.append({"id": "between", "content": "intruder",
                                           "group_id": None, "labels": []})
            calls.append(1)
            return out

        with mock.patch.object(ea, "answer_phase", write_after_the_first_question):
            self.assertEqual(arm.run("answer"), 1)
        audit = arm.rows("audit.jsonl")[-1]
        self.assertEqual((audit["answer_phase_writes_total"], audit["claims_delta"],
                          audit["observe_writes"]), (0, 1, 0))
        self.assertFalse(audit["no_answer_phase_writes"])
        self.assertEqual(len(arm.rows("answers.jsonl")), len(calls))
        self.assertGreater(len(calls), 1)

    def test_an_unmeasured_answer_leaves_the_audit_dirty(self):
        arm = Arm(self)
        self.assertEqual(arm.run("observe"), 0)
        self.assertEqual(arm.run("answer", env={"FAKE_ANSWER_EXIT": "3"}), 1)
        audit = arm.rows("audit.jsonl")[-1]
        self.assertEqual((audit["answer_events"], audit["answer_events_unmeasured"],
                          audit["claims_delta"]), (1, 1, 0))
        self.assertFalse(audit["no_answer_phase_writes"])

    def test_answering_resumes(self):
        arm = Arm(self)
        self.assertEqual(arm.run("observe,answer"), 0)
        n = len(arm.prompts())
        self.assertEqual(arm.run("answer"), 0)
        self.assertEqual(len(arm.prompts()), n, "answered questions are not asked again")


class JudgeAndScoreTest(unittest.TestCase):
    ANSWERS = {
        "What does Ari paint?": "Watercolours",
        "What did Ari paint first?": "A lighthouse",
        "When did Ari adopt a cat?": "In 2029",
        "What did Bo do at the lake?": "hiking",
        "Would Ari enjoy an art class?": "Likely yes",
        "What did Bo paint?": "Not mentioned in the conversation.",
    }

    def test_scores_per_question_and_category(self):
        arm = Arm(self, per_category=3)
        env = {"FAKE_ANSWERS": json.dumps(self.ANSWERS)}
        self.assertEqual(arm.run(env=env), 0)
        score = load_json(os.path.join(arm.out, "score.json"))
        by_q = {r["qid"]: r for r in arm.rows("scores.jsonl")}
        self.assertEqual(len(by_q), 7)
        f1 = {q: round(r["f1"], 4) for q, r in by_q.items()}
        self.assertEqual(f1, {
            "conv-a/q000": 1.0,     # watercolours
            "conv-a/q001": 1.0,     # a lighthouse ("a" is dropped)
            "conv-a/q002": 0.0,     # abstained on a category-4 question
            "conv-a/q003": 0.6667,  # "in 2029" against 2029 (an int gold)
            "conv-a/q004": 0.5,     # one of "hiking, camping"
            "conv-a/q005": 1.0,     # category 3: only the gold before ";" counts
            "conv-a/q006": 1.0,     # adversarial: abstained
        })
        self.assertEqual(score["questions"], 7)
        self.assertEqual(score["by_category"]["4 single-hop"]["n"], 3)
        self.assertAlmostEqual(score["by_category"]["4 single-hop"]["f1"], 2 / 3)
        self.assertEqual(score["judge"]["correct"], 7)
        self.assertEqual(score["judge"]["score"], 1.0)
        self.assertTrue(score["no_answer_phase_writes"])
        self.assertEqual(score["pins"]["dataset_commit"], arm.cfg["dataset"]["commit"])

    def test_the_judge_score_weighs_partial_and_wrong_grades(self):
        arm = Arm(self, per_category=3)
        grades = {"What does Ari paint?": "partially", "What did Ari paint first?": "wrong",
                  "Where does the cat play?": "partially", "What did Bo paint?": "wrong"}
        self.assertEqual(arm.run(env={"FAKE_JUDGE_GRADES": json.dumps(grades)}), 0)
        score = load_json(os.path.join(arm.out, "score.json"))
        judge = score["judge"]
        self.assertEqual((judge["correct"], judge["partially"], judge["wrong"]), (3, 2, 2))
        self.assertAlmostEqual(judge["score"], (3 * 1.0 + 2 * 0.5) / 7)
        single_hop = score["by_category"]["4 single-hop"]["judge"]
        self.assertAlmostEqual(single_hop["score"], (0.5 + 0.0 + 0.5) / 3)
        self.assertEqual(score["by_category"]["5 adversarial"]["judge"]["score"], 0.0)

    def rescore_with_other_models(self, arm):
        """Score alone, under a config that names models that wrote no row."""
        cfg = json.loads(json.dumps(arm.cfg))
        cfg["llm"]["model"] = cfg["judge"]["model"] = "another-model"
        path = os.path.join(arm.tmp.name, "other.json")
        dump_json(path, cfg)
        return arm.run(phases="score", config=path)

    def test_the_score_names_the_models_that_wrote_the_rows(self):
        arm = Arm(self, per_category=1)
        self.assertEqual(arm.run(), 0)
        self.assertEqual(self.rescore_with_other_models(arm), 0)
        pins = load_json(os.path.join(arm.out, "score.json"))["pins"]
        self.assertEqual((pins["model"], pins["judge_model"]),
                         (arm.cfg["llm"]["model"], arm.cfg["judge"]["model"]))

    def test_score_refuses_rows_from_more_than_one_model(self):
        for name in ("answers.jsonl", "judge.jsonl"):
            with self.subTest(name):
                arm = Arm(self, per_category=1)
                self.assertEqual(arm.run(phases="observe,answer,judge"), 0)
                rows = arm.rows(name)
                rows[0]["model"] = "another-model"
                with open(os.path.join(arm.out, name), "w") as f:
                    f.writelines(json.dumps(r) + "\n" for r in rows)
                with self.assertRaises(SystemExit) as caught:
                    arm.run(phases="score")
                self.assertEqual(caught.exception.code, 2)
                self.assertFalse(os.path.exists(os.path.join(arm.out, "score.json")))

    def test_the_judge_is_blind_to_memories(self):
        arm = Arm(self, per_category=1)
        self.assertEqual(arm.run(), 0)
        judge_prompts = [p for p in arm.prompts() if "Gold answer:" in p]
        self.assertEqual(len(judge_prompts), len(arm.rows("answers.jsonl")))
        lines = [x["text"] for x in load_json(DATA)[0]["conversation"]["session_1"]]
        for p in judge_prompts:
            self.assertIsNone(re.search(r"D\d+:\d+", p), "no line id reaches the judge")
            self.assertEqual([t for t in lines if len(t) > 8 and t in p], [])

    def test_an_unparsed_judge_reply_is_retried_once_then_left_unjudged(self):
        arm = Arm(self, per_category=1)
        rc = arm.run(env={"FAKE_JUDGE_REPLY": "Correct, I think."})
        self.assertEqual(rc, 1)
        n = len(arm.rows("answers.jsonl"))
        self.assertEqual(len([p for p in arm.prompts() if "Gold answer:" in p]), 2 * n)
        self.assertEqual(arm.rows("judge.jsonl"), [])
        score = load_json(os.path.join(arm.out, "score.json"))
        self.assertEqual((score["judge"]["graded"], score["judge"]["unjudged"]), (0, n))
        self.assertIsNone(score["judge"]["score"])


class RefusalTest(unittest.TestCase):
    def test_fetch_checks_the_pinned_sha256(self):
        arm = Arm(self)
        out = os.path.join(arm.tmp.name, "locomo10.json")
        self.assertEqual(la.main(["fetch", "--config", arm.config, "--out", out]), 0)
        self.assertEqual(sha256(out), sha256(DATA))
        cfg = dict(arm.cfg, dataset=dict(arm.cfg["dataset"], sha256="0" * 64))
        bad = os.path.join(arm.tmp.name, "bad.json")
        dump_json(bad, cfg)
        out2 = os.path.join(arm.tmp.name, "other.json")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(la.main(["fetch", "--config", bad, "--out", out2]), 1)
        self.assertFalse(os.path.exists(out2))
        self.assertFalse(os.path.exists(out2 + ".part"))

    def test_fetch_creates_the_output_directory(self):
        arm = Arm(self)
        out = os.path.join(arm.tmp.name, "new", "dir", "locomo10.json")
        self.assertEqual(la.main(["fetch", "--config", arm.config, "--out", out]), 0)
        self.assertEqual(sha256(out), sha256(DATA))

    def test_run_refuses_data_that_is_not_the_pinned_file(self):
        arm = Arm(self)
        other = os.path.join(arm.tmp.name, "data.json")
        shutil.copy(DATA, other)
        with open(other, "a") as f:
            f.write(" ")
        with contextlib.redirect_stderr(io.StringIO()):
            rc = la.main(["run", "--config", arm.config, "--state-dir", arm.state, "--data",
                          other, "--out-dir", arm.out, "--phases", "observe"])
        self.assertEqual(rc, 1)
        self.assertEqual(arm.api.claims, [])

    def test_a_refused_first_write_is_reported_not_a_traceback(self):
        arm = Arm(self)
        path = os.path.join(arm.state, ea.STATE_FILE)
        state = load_json(path)
        state["group_id"] = "00000000-0000-0000-0000-000000000000"  # not a bench group
        ea.save_state(arm.state, state)
        self.assertEqual(arm.run("observe"), 1)
        self.assertIn("a observe write answered 403", arm.stderr)
        audit = arm.rows("audit.jsonl")[-1]
        self.assertEqual((audit["observe_writes"], audit["claims_delta"]), (0, 0))

    def test_run_refuses_a_config_init_did_not_pin(self):
        arm = Arm(self)
        cfg = dict(arm.cfg, recall=dict(arm.cfg["recall"], k=3))
        other = os.path.join(arm.tmp.name, "other-config.json")
        dump_json(other, cfg)
        self.assertEqual(arm.run("observe", config=other), 2)
        self.assertEqual(arm.api.claims, [])

    def test_a_non_locomo_config_is_refused(self):
        arm = Arm(self)
        cfg = dict(arm.cfg, benchmark={"name": "ama_bench", "concurrency": 1})
        other = os.path.join(arm.tmp.name, "ama.json")
        dump_json(other, cfg)
        with self.assertRaises(SystemExit) as cm, contextlib.redirect_stderr(io.StringIO()):
            la.main(["fetch", "--config", other, "--out", os.path.join(arm.tmp.name, "x")])
        self.assertEqual(cm.exception.code, 2)


class SampleTest(unittest.TestCase):
    def test_fixed_draw_capped_per_category(self):
        data = load_json(DATA)
        a = la.sample_questions(data[0], 2, 7)
        self.assertEqual(a, la.sample_questions(data[0], 2, 7))
        cats = [q["category"] for q in a]
        self.assertEqual(cats, sorted(cats))
        self.assertEqual(cats.count(4), 2)
        adv = [q for q in a if q["category"] == 5][0]
        self.assertIsNone(adv["gold"])
        self.assertEqual(adv["adversarial_answer"], "a lighthouse")
        self.assertEqual([q["gold"] for q in a if q["category"] == 2], ["2029"])


if __name__ == "__main__":
    unittest.main()

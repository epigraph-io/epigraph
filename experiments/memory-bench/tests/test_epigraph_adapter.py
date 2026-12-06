"""Tests for the memory-bench EpiGraph CommandAdapter (epigraph_adapter.py).

Run: python3 -m unittest discover -s experiments/memory-bench/tests

Offline: the API is tests/fake_api.py (it enforces the real routes' scopes),
the LLM is tests/fake_llm.py and the harness is tests/fake_harness.py (it
drives the adapter the way memory-benchmark-harness's CommandAdapter does).
Nothing here needs a database, a network beyond loopback, the claude CLI or
the harness itself.
"""
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
BENCH = os.path.dirname(HERE)
ADAPTER = os.path.join(BENCH, "epigraph_adapter.py")
CONFIG = os.path.join(BENCH, "bench-config.json")
FAKE_LLM = os.path.join(HERE, "fake_llm.py")
FAKE_HARNESS = os.path.join(HERE, "fake_harness.py")
SCENARIOS = os.path.join(HERE, "fixtures", "ama_smoke.jsonl")

sys.path.insert(0, HERE)
sys.path.insert(0, BENCH)

import epigraph_adapter as ea  # noqa: E402
from fake_api import CLIENT_SECRET, FakeApi  # noqa: E402


def load_scenarios():
    with open(SCENARIOS) as f:
        return [json.loads(line) for line in f]


def answer_request(sc, turn_index):
    turn = dict(sc["sessions"][turn_index], expected_answer=None)
    return {"event": "answer", "benchmark": sc["benchmark"], "config": sc["config"],
            "scenario_id": sc["scenario_id"], "seed_context": sc["seed_context"],
            "turn": turn, "history_length": turn_index, "allow_oracle": False}


def observe_request(sc, turn_index):
    turn = sc["sessions"][turn_index]
    return {"event": "observe", "benchmark": sc["benchmark"], "config": sc["config"],
            "scenario_id": sc["scenario_id"], "seed_context": sc["seed_context"],
            "turn": turn, "prediction": "x", "actual_answer": turn["expected_answer"]}


class Bench:
    """A fake API, a state dir with bench.env, and a test config (k = 2)."""

    def __init__(self, tc, k=2, harness_commit=None, concurrency=1, read_scope=None,
                 **api_kwargs):
        self.tc = tc
        self.tmp = tempfile.TemporaryDirectory()
        self.state = os.path.join(self.tmp.name, "state")
        os.makedirs(self.state)
        self.api = FakeApi(**api_kwargs).__enter__()
        self.bench_env = os.path.join(self.state, "bench.env")
        self.api.write_bench_env(self.bench_env)
        with open(CONFIG) as f:
            cfg = json.load(f)
        cfg["recall"]["k"] = k
        cfg["llm"]["command"] = f"{sys.executable} {FAKE_LLM}"
        cfg["harness"]["command"] = [sys.executable, FAKE_HARNESS]
        cfg["benchmark"]["concurrency"] = concurrency
        if read_scope is not None:
            cfg["scopes"]["read"] = read_scope
        if harness_commit:
            cfg["harness"]["commit"] = harness_commit
        self.config = os.path.join(self.tmp.name, "config.json")
        with open(self.config, "w") as f:
            json.dump(cfg, f)
        self.llm_log = os.path.join(self.tmp.name, "llm.log")
        self.env = dict(os.environ, FAKE_LLM_LOG=self.llm_log,
                        FAKE_HARNESS_SCENARIOS=SCENARIOS)

    def close(self):
        self.api.__exit__(None, None, None)
        self.tmp.cleanup()

    def adapter(self, *args, stdin=None):
        return subprocess.run([sys.executable, ADAPTER, *args], input=stdin,
                              capture_output=True, text=True, env=self.env, timeout=120)

    def init(self):
        proc = self.adapter("init", "--config", self.config, "--state-dir", self.state,
                            "--bench-env", self.bench_env)
        self.tc.assertEqual(proc.returncode, 0, proc.stderr)
        return proc

    def event(self, request):
        return self.adapter("event", "--state-dir", self.state, stdin=json.dumps(request))

    def llm_prompts(self):
        if not os.path.exists(self.llm_log):
            return []
        with open(self.llm_log) as f:
            return [json.loads(line) for line in f]


class SeedFlatteningTest(unittest.TestCase):
    def test_an_ama_trajectory_becomes_the_task_then_one_memory_per_step(self):
        sc = load_scenarios()[0]
        mems = ea.memories_from_seed("ama_bench", sc["seed_context"], max_items=10, max_chars=500)
        self.assertEqual(len(mems), 4)
        self.assertTrue(mems[0].startswith("Task: Find the cheapest lamp"))
        self.assertIn("Step 1", mems[2])
        self.assertIn("paper lamp costs 12", mems[2])

    def test_flattening_caps_items_and_characters(self):
        sc = load_scenarios()[0]
        mems = ea.memories_from_seed("ama_bench", sc["seed_context"], max_items=2, max_chars=20)
        self.assertEqual(len(mems), 2)
        self.assertTrue(all(len(m) <= 20 for m in mems))

    def test_a_seed_with_memory_documents_becomes_one_memory_per_document(self):
        seed = {"memory_documents": [{"content": "alpha"}, {"content": " "}, {"content": "beta"}]}
        self.assertEqual(ea.memories_from_seed("other", seed, 10, 100), ["alpha", "beta"])
        self.assertEqual(ea.memories_from_seed("other", None, 10, 100), [])


class InitTest(unittest.TestCase):
    def test_init_mints_a_read_only_answer_token_and_a_private_bench_group(self):
        b = Bench(self)
        self.addCleanup(b.close)
        b.init()
        state_file = os.path.join(b.state, "adapter-state.json")
        self.assertEqual(stat.S_IMODE(os.stat(state_file).st_mode), 0o600)
        with open(state_file) as f:
            state = json.load(f)
        self.assertEqual(state["read_token"]["scopes"], ["claims:read"])
        self.assertIn("claims:write", state["write_token"]["scopes"])
        self.assertEqual(len(b.api.groups), 1)
        self.assertEqual(state["group_id"], next(iter(b.api.groups)))
        # The read token's write was tried, and refused.
        probes = [e for e in b.api.log if e["method"] == "POST" and e["path"] == "/api/v1/claims"]
        self.assertEqual(len(probes), 1)
        self.assertEqual(probes[0]["scopes"], ["claims:read"])
        self.assertEqual(b.api.claims, [])

    def test_init_refuses_an_answer_token_that_can_write(self):
        b = Bench(self, ignore_requested_scope=True)
        self.addCleanup(b.close)
        proc = b.adapter("init", "--config", b.config, "--state-dir", b.state,
                         "--bench-env", b.bench_env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("answer-phase token", proc.stderr)
        self.assertFalse(os.path.exists(os.path.join(b.state, "adapter-state.json")))

    def test_init_refuses_an_answer_token_whose_scope_hides_a_write_grant(self):
        # The token response names claims:read only, but the API lets it
        # write: only the refused-write probe can catch that.
        b = Bench(self, misreport_scope=True)
        self.addCleanup(b.close)
        proc = b.adapter("init", "--config", b.config, "--state-dir", b.state,
                         "--bench-env", b.bench_env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("not 403", proc.stderr)
        self.assertFalse(os.path.exists(os.path.join(b.state, "adapter-state.json")))

    def test_a_granted_write_scope_is_refused_before_any_request(self):
        # Port 9 (discard) is closed: a request would raise URLError, not
        # AdapterError, so this shows the scope check runs first.
        for scope in ("claims:write", "groups:admin", "claims:delete"):
            with self.assertRaisesRegex(ea.AdapterError, "write scopes"):
                ea.check_read_only("http://127.0.0.1:9",
                                   {"token": "t", "scopes": ["claims:read", scope]},
                                   "agent", "group")

    def test_init_refuses_a_config_whose_answer_scope_is_not_exactly_claims_read(self):
        for scope in ("claims:read claims:write", "claims:read groups:read", ""):
            b = Bench(self, read_scope=scope)
            self.addCleanup(b.close)
            proc = b.adapter("init", "--config", b.config, "--state-dir", b.state,
                             "--bench-env", b.bench_env)
            self.assertEqual(proc.returncode, 2, scope)
            self.assertIn("scopes.read", proc.stderr)
            self.assertEqual(b.api.log, [], scope)

    def test_the_answer_phase_client_refuses_every_write_before_any_request(self):
        # Port 9 (discard) is closed: a request would raise URLError.
        api = ea.ReadOnlyApi("http://127.0.0.1:9", "t")
        for method, path in (("POST", "/api/v1/claims"), ("POST", "/api/v1/groups"),
                             ("PUT", ea.SEARCH_PATH), ("PATCH", "/api/v1/claims/x"),
                             ("DELETE", "/api/v1/claims/x")):
            with self.assertRaises(ea.AnswerPhaseWrote, msg=(method, path)):
                api._call(method, path, body={})
        self.assertEqual(api.reads, 0)

    def test_init_refuses_an_api_that_is_not_on_loopback(self):
        b = Bench(self)
        self.addCleanup(b.close)
        b.api.write_bench_env(b.bench_env, base_url="http://198.51.100.7:8080")
        proc = b.adapter("init", "--config", b.config, "--state-dir", b.state,
                         "--bench-env", b.bench_env)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("loopback", proc.stderr)
        self.assertEqual(b.api.log, [])


class EventTest(unittest.TestCase):
    def setUp(self):
        self.b = Bench(self, k=2)
        self.addCleanup(self.b.close)
        self.b.init()
        self.scenarios = load_scenarios()
        with open(os.path.join(self.b.state, "adapter-state.json")) as f:
            self.state = json.load(f)

    def test_observe_writes_the_turn_into_the_bench_group_with_the_write_token(self):
        proc = self.b.event(observe_request(self.scenarios[0], 0))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(len(self.b.api.claims), 1)
        claim = self.b.api.claims[0]
        self.assertEqual(claim["group_id"], self.state["group_id"])
        self.assertIn("paper lamp", claim["content"])
        marker = ea.scenario_marker(self.state["run_id"], "ama_bench", "web", "ep-1")
        self.assertTrue(claim["content"].startswith(marker))
        self.assertEqual(json.loads(proc.stdout)["metadata"]["memory_writes"], 1)

    def test_the_answer_phase_reads_with_the_read_only_token_and_writes_nothing(self):
        # Seed both scenarios (the first answer of each), then answer again.
        for sc in self.scenarios:
            self.assertEqual(self.b.event(answer_request(sc, 0)).returncode, 0)
        self.assertEqual(len(self.b.api.claims), 8)
        start = len(self.b.api.log)
        proc = self.b.event(answer_request(self.scenarios[0], 1))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        answer_log = self.b.api.log[start:]
        self.assertTrue(answer_log)
        for entry in answer_log:
            self.assertEqual(entry["scopes"], ["claims:read"], entry)
            self.assertNotEqual((entry["method"], entry["path"]), ("POST", "/api/v1/claims"))
        self.assertEqual(len(self.b.api.claims), 8)
        out = json.loads(proc.stdout)
        self.assertEqual(out["prediction"], "fake answer")
        meta = out["metadata"]
        self.assertEqual((meta["memory_writes"], meta["answer_phase_writes"]), (0, 0))
        self.assertEqual(meta["seed_writes"], 0)
        self.assertEqual(meta["k"], 2)
        self.assertEqual(meta["model"], self.state["config"]["llm"]["model"])
        # One LLM call, holding exactly k memories, all from this scenario.
        prompt = self.b.llm_prompts()[-1]
        marker = ea.scenario_marker(self.state["run_id"], "ama_bench", "web", "ep-1")
        other = ea.scenario_marker(self.state["run_id"], "ama_bench", "game", "ep-2")
        self.assertEqual(prompt.count(marker), 0)  # markers are stripped for the model
        self.assertNotIn(other, prompt)
        self.assertNotIn("tower", prompt)
        self.assertEqual(len(out["retrieved_context"]), 2)
        self.assertEqual(len(self.b.llm_prompts()), 3)

    def test_the_first_answer_of_a_scenario_seeds_it_with_the_write_token_before_answering(self):
        proc = self.b.event(answer_request(self.scenarios[0], 0))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        meta = json.loads(proc.stdout)["metadata"]
        self.assertEqual(meta["seed_writes"], 4)
        self.assertEqual(meta["answer_phase_writes"], 0)
        writes = [e for e in self.b.api.log
                  if e["method"] == "POST" and e["path"] == "/api/v1/claims"]
        # 1 refused probe at init (read token), then 4 seed writes (write token).
        self.assertEqual([("claims:write" in e["scopes"]) for e in writes],
                         [False, True, True, True, True])
        again = self.b.event(answer_request(self.scenarios[0], 1))
        self.assertEqual(json.loads(again.stdout)["metadata"]["seed_writes"], 0)

    def test_a_token_that_could_expire_during_the_llm_call_is_reminted_first(self):
        # 60 s beyond the LLM timeout is too close: the token could expire
        # between the answer phase's before and after counts.
        path = os.path.join(self.b.state, "adapter-state.json")
        self.state["read_token"]["expires_at"] = (
            time.time() + self.state["config"]["llm"]["timeout_secs"] + 60)
        with open(path, "w") as f:
            json.dump(self.state, f)
        old = self.state["read_token"]["token"]
        proc = self.b.event(answer_request(self.scenarios[0], 0))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(path) as f:
            self.assertNotEqual(json.load(f)["read_token"]["token"], old)

    def test_a_write_during_the_answer_phase_fails_the_event(self):
        self.assertEqual(self.b.event(answer_request(self.scenarios[0], 0)).returncode, 0)
        self.b.api.write_on_search = True
        proc = self.b.event(answer_request(self.scenarios[0], 1))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("answer phase", proc.stderr)


class RunTest(unittest.TestCase):
    def make_harness_checkout(self, tmp):
        repo = os.path.join(tmp, "harness")
        os.makedirs(repo)
        git = ["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com"]
        subprocess.run(["git", "init", "-q", repo], check=True)
        subprocess.run(git + ["commit", "-q", "--allow-empty", "-m", "pin"], check=True)
        sha = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], check=True,
                             capture_output=True, text=True).stdout.strip()
        return repo, sha

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo, self.sha = self.make_harness_checkout(self.tmp.name)
        self.score = os.path.join(self.tmp.name, "score.json")

    def run_bench(self, b):
        return b.adapter("run", "--config", b.config, "--state-dir", b.state,
                         "--harness-dir", self.repo, "--out", self.score)

    def test_a_smoke_run_writes_the_score_file_and_proves_the_answer_phases_wrote_nothing(self):
        b = Bench(self, harness_commit=self.sha)
        self.addCleanup(b.close)
        b.init()
        proc = self.run_bench(b)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(self.score) as f:
            score = json.load(f)
        self.assertEqual(score["turn_count"], 4)
        self.assertTrue(all(r["error"] is None for r in score["results"]))
        with open(self.score + ".epigraph.json") as f:
            audit = json.load(f)
        self.assertEqual(audit["answer_events"], 4)
        self.assertEqual(audit["answer_phase_writes_total"], 0)
        # Every claim the API gained is one the seed and observe phases wrote.
        self.assertEqual(audit["claims_delta"], audit["seed_and_observe_writes"])
        self.assertEqual(audit["claims_delta"], len(b.api.claims))
        self.assertEqual(audit["claims_delta"], 2 * 4 + 4)
        self.assertTrue(audit["no_answer_phase_writes"])
        self.assertEqual(audit["pins"]["harness_commit"], self.sha)
        for key in ("k", "model", "seed"):
            self.assertIn(key, audit["pins"])
        # The adapter command the harness ran carries no credential.
        self.assertNotIn(CLIENT_SECRET, score["adapter"])
        self.assertNotIn("tok-", score["adapter"])

    def test_a_write_during_an_answer_phase_fails_the_run(self):
        b = Bench(self, harness_commit=self.sha)
        self.addCleanup(b.close)
        b.init()
        b.api.write_on_search = True
        proc = self.run_bench(b)
        self.assertNotEqual(proc.returncode, 0)
        with open(self.score + ".epigraph.json") as f:
            self.assertFalse(json.load(f)["no_answer_phase_writes"])

    def test_a_count_that_cannot_see_the_bench_writes_fails_the_run(self):
        # GET /api/v1/claims `total` leaves out group claims: every answer
        # event's before/after count reads 0 and 0. Only the run's delta
        # check (the API gained what seed and observe wrote) catches it.
        b = Bench(self, harness_commit=self.sha)
        self.addCleanup(b.close)
        b.init()
        b.api.count_hides_group_claims = True
        proc = self.run_bench(b)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        with open(self.score + ".epigraph.json") as f:
            audit = json.load(f)
        self.assertEqual(audit["answer_phase_writes_total"], 0)
        self.assertEqual(audit["answer_events_unmeasured"], 0)
        self.assertEqual(audit["claims_delta"], 0)
        self.assertEqual(audit["seed_and_observe_writes"], 2 * 4 + 4)
        self.assertFalse(audit["no_answer_phase_writes"])

    def test_an_answer_event_that_was_not_measured_fails_the_run(self):
        # The LLM fails, so each answer event stops before its after-count
        # and its ledger entry reads answer_phase_writes: null. The harness
        # records the errors and exits 0; the seed writes match the delta.
        b = Bench(self, harness_commit=self.sha)
        self.addCleanup(b.close)
        b.init()
        b.env["FAKE_LLM_FAIL"] = "1"
        proc = self.run_bench(b)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        with open(self.score + ".epigraph.json") as f:
            audit = json.load(f)
        self.assertEqual(audit["harness_exit_code"], 0)
        self.assertEqual(audit["answer_events"], 4)
        self.assertEqual(audit["answer_events_unmeasured"], 4)
        self.assertEqual(audit["answer_phase_writes_total"], 0)
        self.assertEqual(audit["claims_delta"], audit["seed_and_observe_writes"])
        self.assertFalse(audit["no_answer_phase_writes"])

    def test_a_config_edited_after_init_is_refused(self):
        b = Bench(self, harness_commit=self.sha)
        self.addCleanup(b.close)
        b.init()
        with open(b.config) as f:
            cfg = json.load(f)
        cfg["recall"]["k"] = 5
        with open(b.config, "w") as f:
            json.dump(cfg, f)
        proc = self.run_bench(b)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("re-run init", proc.stderr)
        self.assertFalse(os.path.exists(self.score))

    def test_a_harness_checkout_off_the_pinned_commit_is_refused(self):
        b = Bench(self, harness_commit="0" * 40)
        self.addCleanup(b.close)
        b.init()
        proc = self.run_bench(b)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("pinned commit", proc.stderr)
        self.assertFalse(os.path.exists(self.score))

    def test_a_config_with_concurrency_above_one_is_refused(self):
        b = Bench(self, harness_commit=self.sha, concurrency=4)
        self.addCleanup(b.close)
        proc = b.adapter("init", "--config", b.config, "--state-dir", b.state,
                         "--bench-env", b.bench_env)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("concurrency", proc.stderr)


class PinnedConfigTest(unittest.TestCase):
    def test_the_shipped_config_pins_harness_k_model_and_seed(self):
        with open(CONFIG) as f:
            cfg = json.load(f)
        self.assertRegex(cfg["harness"]["commit"], r"^[0-9a-f]{40}$")
        self.assertEqual(cfg["benchmark"]["name"], "ama_bench")
        self.assertEqual(cfg["benchmark"]["concurrency"], 1)
        self.assertIsInstance(cfg["recall"]["k"], int)
        self.assertTrue(cfg["llm"]["model"])
        self.assertIsNone(cfg["llm"]["command"])
        self.assertIsInstance(cfg["seed"], int)
        self.assertEqual(cfg["scopes"]["read"], "claims:read")


if __name__ == "__main__":
    unittest.main()

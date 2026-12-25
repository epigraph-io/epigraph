"""A judge call that fails is not a verdict: anchor_papers_to_themes must leave
the claim unmarked, so a later run judges it again, and a run in which every
judge call failed must not exit 0 (backlog 5f24b68d). Nor may a run in which a
claim's worker raised, on a refused edge or `anchored_at` write for example.

The judge is the real `judge_via_claude` against a stub `claude` first on PATH.
The candidate queries, the connection and the API client are replaced, so there
is no database and no network.
"""
import os
import sys

import pytest

from scripts import anchor_papers_to_themes as A

# Fails, or answers "no"/"yes", according to the word in the candidate's label.
STUB = """#!/usr/bin/env python3
import json, sys
prompt = sys.stdin.read()
if "label: OUTAGE" in prompt:
    sys.exit("model not available")
verdict = "yes" if "label: MATCH" in prompt else "no"
sys.stdout.write(json.dumps({"result": json.dumps(
    {"verdict": verdict, "confidence": 0.9, "refined_anchor_label": "x"})}))
"""

CLAIM = {"id": "claim-1", "content": "a paper claim", "doc_type": "textbook",
         "public_source": True}


class Response:
    status_code = 200

    def raise_for_status(self):
        pass


class Api:
    """Records the writes in place of EpiGraphClient."""

    def __init__(self, *args, **kwargs):
        self.marked = []
        self.edges = []

    def patch(self, path, json):
        assert "anchored_at" in json["properties"]
        self.marked.append(path.rsplit("/", 1)[1])
        return Response()

    def post(self, path, json):
        self.edges.append(json["target_id"])
        return Response()


class Conn:
    """Answers the maintenance-session probe as the maintenance login does;
    every other statement is accepted and ignored."""

    autocommit = False
    answer = None

    def cursor(self, *args, **kwargs):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, *args):
        if "relrowsecurity" in sql:
            self.answer = (True, False, True)
        elif "epigraph_bypass()" in sql:
            self.answer = (True,)
        else:
            self.answer = None

    def fetchone(self):
        return self.answer

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        pass


@pytest.fixture
def candidates(tmp_path, monkeypatch):
    """Put the stub `claude` on PATH; return a setter for the candidate labels."""
    exe = tmp_path / "claude"
    exe.write_text(STUB)
    exe.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")

    def set_labels(*labels):
        rows = [{"id": f"theme-{label}", "label": label, "description": "d",
                 "source_textbook_claim_id": f"textbook-{label}", "public_source": True}
                for label in labels]
        monkeypatch.setattr(A, "hnsw_theme_candidates", lambda *a, **k: rows)

    return set_labels


def anchor(api):
    A.anchor_one(Conn(), api, CLAIM, "textbook", top_k=8, min_sim=0.45,
                 maybe_threshold=0.6, dry_run=False)


def test_claim_is_unmarked_when_every_judge_call_fails(candidates):
    candidates("OUTAGE-1", "OUTAGE-2")
    api = Api()
    anchor(api)
    assert (api.marked, api.edges) == ([], [])


def test_claim_is_unmarked_when_one_judge_call_fails_and_the_rest_say_no(candidates):
    candidates("OUTAGE", "UNRELATED")
    api = Api()
    anchor(api)
    assert (api.marked, api.edges) == ([], [])


def test_a_yes_is_stored_but_the_claim_stays_unmarked_when_another_call_fails(candidates):
    candidates("OUTAGE", "MATCH")
    api = Api()
    anchor(api)
    assert (api.marked, api.edges) == ([], ["textbook-MATCH"])


@pytest.mark.parametrize("label, edges", [("UNRELATED", []), ("MATCH", ["textbook-MATCH"])])
def test_claim_is_marked_when_every_candidate_was_judged(candidates, label, edges):
    """Control: without a failure the claim leaves the work-list, as before."""
    candidates(label)
    api = Api()
    anchor(api)
    assert (api.marked, api.edges) == (["claim-1"], edges)


@pytest.mark.parametrize("labels, code", [
    (("OUTAGE-1", "OUTAGE-2"), 1),
    (("OUTAGE", "UNRELATED"), 0),
    (("UNRELATED",), 0),
    ((), 0),
])
def test_exit_code_is_nonzero_only_when_every_judge_call_failed(
        candidates, monkeypatch, capsys, labels, code):
    candidates(*labels)
    monkeypatch.setattr(A, "EpiGraphClient", Api)
    monkeypatch.setattr(A.psycopg2, "connect", lambda *a, **k: Conn())
    monkeypatch.setattr(A, "fetch_paper_claims", lambda *a, **k: [CLAIM])
    monkeypatch.setattr(sys, "argv", ["anchor", "--database-url", "unused",
                                      "--layer", "textbook"])
    assert A.main() == code
    failed = sum(label.startswith("OUTAGE") for label in labels)
    assert (f"{failed} of {len(labels)} judge calls failed" in capsys.readouterr().err) \
        == bool(failed)


class Refused:
    status_code = 403

    def raise_for_status(self):
        raise RuntimeError("403 Forbidden")


@pytest.mark.parametrize("refuse, code", [
    ((), 0),
    (("post",), 1),
    (("patch",), 1),
    # One claim fails, the other is anchored: still not a clean run.
    (("patch claim-2",), 1),
])
def test_exit_code_is_nonzero_when_a_claims_worker_raised(
        candidates, monkeypatch, capsys, refuse, code):
    candidates("MATCH")

    class RefusingApi(Api):
        def post(self, path, json):
            return Refused() if "post" in refuse else super().post(path, json)

        def patch(self, path, json):
            if "patch" in refuse or f"patch {path.rsplit('/', 1)[1]}" in refuse:
                return Refused()
            return super().patch(path, json)

    api = RefusingApi()
    monkeypatch.setattr(A, "EpiGraphClient", lambda *a, **k: api)
    monkeypatch.setattr(A.psycopg2, "connect", lambda *a, **k: Conn())
    monkeypatch.setattr(A, "fetch_paper_claims",
                        lambda *a, **k: [CLAIM, {**CLAIM, "id": "claim-2"}])
    monkeypatch.setattr(sys, "argv", ["anchor", "--database-url", "unused",
                                      "--layer", "textbook"])
    assert A.main() == code
    err = capsys.readouterr().err
    fatal = err.count("[fatal]")
    assert sorted(api.marked) == ["claim-1", "claim-2"][:2 - fatal]
    assert (f"{fatal} of 2 claims ended in an error" in err) == bool(code)

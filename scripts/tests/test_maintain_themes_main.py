"""maintain_themes.py's `main` ends with its JSON report, and exits 0 unless a
reassignment was refused.

It once read two names an earlier change had stopped defining, so every run
raised NameError after its writes were done: no report, exit 1. These tests run
the whole of `main` against a stub of the HTTP layer (`requests.get` and
`requests.post`), so every phase's own code runs.
"""
from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

import pytest

requests = pytest.importorskip("requests")

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

CLAIM = "11111111-aaaa-4aaa-8aaa-000000000001"
THEME = {"theme_id": "t-1", "label": "wide", "avg_distance": 0.6, "claim_count": 3000}
DISTANT = {"source_theme": "wide", "distant_claims": 25, "avg_distance": 0.5}


class _Resp:
    def __init__(self, payload, refused=False):
        self._payload = payload
        self._refused = refused

    def raise_for_status(self):
        if self._refused:
            raise requests.HTTPError("403 Client Error")

    def json(self):
        return self._payload


class _Api:
    """Answers the theme endpoints; records every POST path and body."""

    def __init__(self, empty=False, refuse_reassign=False):
        self.empty = empty
        self.refuse_reassign = refuse_reassign
        self.posts = []

    def get(self, url, params=None, headers=None, timeout=None):
        path = url.split("/api/v1", 1)[1]
        answers = {
            "/clusters/boundary-claims": {"claims": [{"claim_id": CLAIM}]},
            "/themes/split-candidates": {"candidates": [THEME]},
            # Below the split's minimum, so the split creates nothing.
            "/themes/t-1/embeddings": {"claims": []},
            "/themes/distant-claims": {"candidates": [DISTANT]},
        }
        return _Resp({} if self.empty else answers[path])

    def post(self, url, json=None, headers=None, timeout=None):
        path = url.split("/api/v1", 1)[1]
        self.posts.append((path, json))
        answers = {
            "/themes/assign-unthemed": {"assigned": 7},
            "/themes/reassign": {"action": "reassigned"},
        }
        return _Resp(answers[path], self.refuse_reassign and path == "/themes/reassign")


@pytest.fixture
def run_main(monkeypatch, capsys):
    def _run(api, *argv):
        pytest.importorskip("numpy")
        pytest.importorskip("sklearn")
        monkeypatch.setenv("EPIGRAPH_TOKEN", "test-token-not-a-secret")
        monkeypatch.setattr(sys, "argv", ["maintain_themes.py", *argv])
        monkeypatch.delitem(sys.modules, "maintain_themes", raising=False)
        module = importlib.import_module("maintain_themes")
        monkeypatch.setattr(module.requests, "get", api.get)
        monkeypatch.setattr(module.requests, "post", api.post)
        rc = module.main()
        out, _run.err = capsys.readouterr()
        return rc, json.loads(out)

    yield _run
    sys.modules.pop("maintain_themes", None)


def test_a_real_run_ends_with_its_report(run_main):
    api = _Api()
    rc, report = run_main(api)

    assert rc == 0
    assert report["assigned"] == 7
    assert report["phase_1_5_misplaced"]["reassigned"] == 1
    assert report["splits"] == 0
    assert report["split_candidates"] == [THEME]
    assert report["new_theme_candidates"] == [DISTANT]
    assert [p for p, _ in api.posts] == ["/themes/assign-unthemed", "/themes/reassign"]


def test_a_refused_reassignment_fails_the_run_after_its_report(run_main):
    rc, report = run_main(_Api(refuse_reassign=True))

    assert rc == 1
    assert report["phase_1_5_misplaced"]["errors"] == 1
    assert report["new_theme_candidates"] == [DISTANT]  # the later phases still ran
    assert "Checked 1, reassigned 0, unthemed 0, kept 0, errors 1" in run_main.err


def test_a_dry_run_ends_with_its_report_and_asks_for_no_write(run_main):
    api = _Api()
    rc, report = run_main(api, "--dry-run")

    assert rc == 0
    assert report["assigned"] == 0
    assert report["split_candidates"] == [THEME]
    # The one POST a dry run sends only evaluates.
    assert [(p, b["execute"]) for p, b in api.posts] == [("/themes/reassign", False)]


def test_a_dry_run_with_nothing_to_do_still_reports(run_main):
    rc, report = run_main(_Api(empty=True), "--dry-run")

    assert rc == 0
    assert report["phase_1_5_misplaced"]["checked"] == 0
    assert (report["split_candidates"], report["new_theme_candidates"]) == ([], [])


def test_the_report_claims_no_centroid_work(run_main):
    """Centroids are another tool's job: a zero here would read as a result."""
    _rc, report = run_main(_Api())
    assert not [k for k in report if "centroid" in k or k in ("total_themes", "top_themes")]

"""scripts/recall_route_ab.py: the A/B replay's arithmetic and its refusals.

Backlog a47df8ed, d7f34c9b, 29b93cd6. The end-to-end tests run `main` against a
real HTTP server on 127.0.0.1 that answers as the introspection endpoint and
the two retrieval routes do, and check the requests it received.
"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))
import recall_route_ab as ab  # noqa: E402

THEME = {"themes": [{"theme_id": "t", "label": "l"}], "added": 1}


def page(ids, ms=1.0, theme_leg=None, no_dense_leg=False):
    return {"ids": list(ids), "ms": ms, "theme_leg": theme_leg, "no_dense_leg": no_dense_leg}


def row(line, a, b, limit=10):
    return {"line": line, "limit": limit, "a": a, "b": b}


# ---- arithmetic --------------------------------------------------------------


@pytest.mark.parametrize(
    "a, b, want",
    [
        ("abcd", "abcd", 1.0),
        ("abcd", "dcba", 1.0),
        ("ab", "abcd", 0.5),  # over the longer page, whichever side it is on
        ("abcd", "ab", 0.5),
        ("ab", "cd", 0.0),
        ("", "ab", 0.0),
        ("", "", None),
    ],
)
def test_overlap_is_over_the_longer_page(a, b, want):
    assert ab.overlap(list(a), list(b)) == want


def test_percentile_is_nearest_rank():
    values = [float(v) for v in range(20, 0, -1)]
    assert ab.percentile(values, 95) == 19.0
    assert ab.percentile(values, 100) == 20.0
    assert ab.percentile([7.0], 95) == 7.0
    assert ab.percentile([], 95) is None


def test_the_fired_subset_is_reported_apart_from_the_diluted_whole():
    rows = [row(n, page("abcdef", ms=10), page("abcdef", ms=20)) for n in range(1, 9)]
    rows.append(row(9, page("ab", ms=30), page("abcd", ms=90, theme_leg=dict(THEME, added=2))))
    rows.append(row(10, page("", ms=30), page("", ms=70, theme_leg=dict(THEME, added=0))))
    r = ab.summarize(rows, [], "similarity", "auto")

    assert r["complete"] is True
    assert r["all"]["overlap_mean"] == pytest.approx(8.5 / 9, abs=1e-4)
    assert r["all"]["both_empty"] == 1
    assert r["baseline_short_pages"] == 2
    fired = r["theme_leg_fired"]
    assert fired["share"] == 0.2
    assert (fired["added"], fired["queries_with_added"], fired["queries"]) == (2, 1, 2)
    assert fired["overlap_mean"] == 0.5
    assert (fired["gained_by_candidate"], fired["lost_by_candidate"]) == (2, 0)
    assert fired["baseline_latency"] == {"median_ms": 30, "p95_ms": 30}
    assert fired["candidate_latency"] == {"median_ms": 80, "p95_ms": 90}
    assert r["changed_without_theme_leg"] == 0


def test_a_page_that_moved_without_the_theme_leg_is_counted_as_noise():
    r = ab.summarize([row(1, page("ab"), page("ba"))], [], "similarity", "auto")
    assert r["changed_without_theme_leg"] == 1
    assert (r["all"]["same_set"], r["all"]["same_ranking"]) == (1, 0)


def test_a_short_page_is_judged_against_the_query_own_limit():
    rows = [row(1, page("ab"), page("ab"), limit=2), row(2, page("ab"), page("ab"), limit=3)]
    assert ab.summarize(rows, [], "similarity", "auto")["baseline_short_pages"] == 1


def test_a_query_answered_without_the_dense_leg_is_excluded():
    rows = [
        row(1, page("ab"), page("ab")),
        row(2, page("ab", no_dense_leg=True), page("cd")),
        row(3, page("ab"), page("cd", no_dense_leg=True)),
    ]
    r = ab.summarize(rows, [], "semantic", "similarity")
    assert (r["no_dense_leg"], r["all"]["queries"], r["all"]["overlap_mean"]) == (2, 1, 1.0)
    assert "theme_leg_fired" not in r
    assert ab.summarize(rows[1:], [], "semantic", "similarity")["complete"] is False


# ---- the query file ----------------------------------------------------------


def test_query_files(tmp_path):
    text = tmp_path / "q.txt"
    text.write_text("# a comment\n\n  first query  \nsecond\n")
    assert ab.load_queries(text, 7) == [
        {"line": 3, "query": "first query", "limit": 7},
        {"line": 4, "query": "second", "limit": 7},
    ]
    stored = tmp_path / "q.jsonl"
    stored.write_text('{"query": "# two\\nlines", "limit": 3}\n{"query": "x"}\n')
    assert ab.load_queries(stored, 7) == [
        {"line": 1, "query": "# two\nlines", "limit": 3},
        {"line": 2, "query": "x", "limit": 7},
    ]


@pytest.mark.parametrize(
    "line", ["not json", '{"q": "x"}', '{"query": " "}', '{"query": "x", "limit": 51}',
             '{"query": "x", "limit": 0}', '{"query": "x", "limit": true}', "[1]"]
)
def test_a_bad_stored_query_is_named_by_line_and_not_echoed(tmp_path, line):
    stored = tmp_path / "q.jsonl"
    stored.write_text('{"query": "fine"}\n' + line + "\n")
    with pytest.raises(ValueError, match="^line 2: ") as e:
        ab.load_queries(stored, 10)
    assert line not in str(e.value)


def test_the_committed_query_set_loads():
    assert len(ab.load_queries(REPO / "scripts" / "recall_compare_queries.txt", 10)) == 30


# ---- end to end --------------------------------------------------------------


@pytest.fixture
def api(monkeypatch):
    """`.answer(path, body, nth)` -> (status, headers, payload); `.seen` holds
    every retrieval request as (path, body)."""

    class Api:
        seen = []
        answer = None

    state = Api()
    state.seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path == "/oauth/introspect":
                status, headers, payload = 200, {}, {"active": True, "scope": "claims:read"}
            else:
                state.seen.append((self.path, body))
                status, headers, payload = state.answer(self.path, body, len(state.seen))
            raw = json.dumps(payload).encode()
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("EPIGRAPH_API_BASE", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("EPIGRAPH_TOKEN", "test-token")
    yield state
    server.shutdown()
    server.server_close()


def envelope(ids, **extra):
    return 200, {}, {"results": [{"claim_id": i} for i in ids], "n_total_candidates": 9, **extra}


def run(capsys, tmp_path, *argv, queries="alpha secret query\nbeta\n"):
    path = tmp_path / "q.txt"
    path.write_text(queries)
    code = ab.main(["--queries", str(path), *argv])
    out = capsys.readouterr()
    return code, json.loads(out.out), out.out + out.err


def test_similarity_against_auto_end_to_end(api, capsys, tmp_path):
    def answer(_path, body, _n):
        if body["route"] == "auto" and body["query"] == "beta":
            return envelope("abc", route_used="auto", theme_leg=THEME)
        return envelope("ab", route_used="similarity")

    api.answer = answer
    detail = tmp_path / "detail.jsonl"
    code, report, printed = run(capsys, tmp_path, "--limit", "4", "--per-query", str(detail))

    assert code == 0
    assert report["theme_leg_fired"]["share"] == 0.5
    assert report["theme_leg_fired"]["gained_by_candidate"] == 1
    assert "secret" not in printed + detail.read_text()
    assert [json.loads(line)["line"] for line in detail.read_text().splitlines()] == [1, 2]
    # A discarded pass over both arms, then the measured one; the arm that goes
    # first alternates. min_truth is the server's unless asked for.
    assert {path for path, _ in api.seen} == {"/api/v1/recall"}
    assert [b["route"] for _, b in api.seen] == ["similarity", "auto"] * 2 + ["auto", "similarity"] * 2
    assert api.seen[0][1] == {"query": "alpha secret query", "limit": 4, "route": "similarity"}


def test_recall_against_semantic_search_end_to_end(api, capsys, tmp_path):
    def answer(path, _body, _n):
        if path == "/api/v1/search/semantic":
            return 200, {}, {"results": [{"claim_id": "a"}], "total": 1}
        return envelope("ab")

    api.answer = answer
    code, report, _ = run(
        capsys, tmp_path, "--candidate", "semantic", "--min-truth", "0", queries="alpha\n"
    )
    assert (code, report["all"]["overlap_mean"], report["no_dense_leg"]) == (0, 0.5, 0)
    assert dict(api.seen) == {
        "/api/v1/recall": {"query": "alpha", "limit": 10, "route": "similarity", "min_truth": 0.0},
        "/api/v1/search/semantic": {"query": "alpha", "limit": 10},
    }


def test_a_server_whose_embedder_is_down_gives_no_report_to_act_on(api, capsys, tmp_path):
    api.answer = lambda *_: (200, {}, {"results": [], "route_used": "similarity"})
    code, report, printed = run(capsys, tmp_path)
    assert code == 1
    assert (report["complete"], report["no_dense_leg"]) == (False, 2)
    assert "no usable query" in printed


def test_a_failed_request_is_a_failure_and_not_an_empty_page(api, capsys, tmp_path):
    def answer(_path, body, _n):
        if body["query"] == "beta" and body["route"] == "auto":
            return 500, {}, {"error": "InternalError"}
        return envelope("ab")

    api.answer = answer
    code, report, _ = run(capsys, tmp_path)
    assert code == 1
    assert report["failed"] == [{"line": 2, "arm": "auto", "error": "HTTP 500"}]
    assert (report["complete"], report["all"]["queries"], report["all"]["both_empty"]) == (False, 1, 0)


def test_a_rate_limit_is_waited_out_and_its_wait_is_not_latency(api):
    waits = []
    api.answer = lambda _p, _b, n: (429, {"Retry-After": "7"}, {}) if n < 3 else envelope("a")
    client = ab.EpiGraphClient(scopes=["claims:read"])
    q = {"line": 1, "query": "x", "limit": 5}
    got = ab.fetch(client, "auto", q, None, sleep=waits.append)
    assert (waits, got["ids"]) == ([7.0, 7.0], ["a"])

    api.answer = lambda *_: (429, {"Retry-After": "9999"}, {})
    waits.clear()
    with pytest.raises(ab.RequestFailed, match="HTTP 429"):
        ab.fetch(client, "auto", q, None, sleep=waits.append)
    assert waits == [ab.MAX_RETRY_AFTER_SECS] * ab.MAX_RATE_LIMIT_WAITS


@pytest.mark.parametrize(
    "argv, said",
    [
        ([], "--queries"),
        (["--queries", "/nonexistent/q.txt"], "--queries"),
        (["--queries", "x", "--candidate", "similarity"], "must differ"),
        (["--queries", "x", "--baseline", "semantic", "--candidate", "semantic-diverse"],
         "recall arm"),
    ],
)
def test_bad_arguments_are_refused_before_any_request(argv, said, capsys, monkeypatch):
    monkeypatch.setattr(ab, "EpiGraphClient", lambda **_: pytest.fail("a client was built"))
    with pytest.raises(SystemExit) as e:
        ab.main(argv)
    assert e.value.code == 2
    assert said in capsys.readouterr().err

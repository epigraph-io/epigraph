"""refine_clusters' interactive path and cluster_claims' discovery step, on the
inputs an operator can give them. A recording connection, except where the
answer depends on which run is newest."""
import json

import numpy as np
import pytest

from scripts import cluster_claims as C
from scripts import refine_clusters as R

NEWEST_SEEDED = "aaaaaaaa-0000-0000-0000-000000000002"
OLDER_ASSIGNED = "aaaaaaaa-0000-0000-0000-000000000001"


class _Conn:
    """Records every statement; `answer(sql)` gives the rows of a read."""

    def __init__(self, answer=lambda sql: []):
        self.answer, self.log, self.rows = answer, [], []

    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.log.append((sql, params))
        self.rows = list(self.answer(sql))

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return self.rows

    def commit(self):
        pass

    def close(self):
        pass


@pytest.mark.parametrize("used", [(0, 1), (0, 2), (1, 2), (0, 1, 2)])
def test_a_refine_stores_each_claims_own_probability_whichever_sublabels_were_used(
        monkeypatch, used):
    """The operator names three sub-labels and may label examples of only some
    of them; every claim is still stored with the probability of the
    sub-label it was given."""
    ids = [str(i) for i in range(12)]
    embeddings = np.zeros((12, 3), dtype=np.float32)
    for i in range(12):
        embeddings[i, i % 3] = 4.0
    monkeypatch.setattr(R, "load_cluster_embeddings", lambda conn, cluster_id, run_id: (
        ids, ["text"] * 12, embeddings, [0.5] * 12, [0.1] * 12, [False] * 12))
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    labelled = [i for i in range(12) if i % 3 in used]
    conn = _Conn()

    R.train_and_apply(conn, 2, "run", [str(i) for i in labelled], [i % 3 for i in labelled],
                      ["a", "b", "c"])

    stored = {p[0]: p for sql, p in conn.log if "INTO claim_clusters" in sql}
    assert sorted(stored) == sorted(ids)
    for i in labelled:
        _, cluster, probability, _, boundary, _, _ = stored[str(i)]
        assert cluster == 200 + i % 3
        assert probability > 0.5, "the assigned sub-label is the likeliest one"
        assert probability == pytest.approx(1.0 - boundary)


def test_a_refine_stores_the_second_highest_probability(monkeypatch):
    """Three sub-labels at uneven distances, so the second and the lowest
    probability differ."""
    ids = [str(i) for i in range(12)]
    classes = [i % 3 for i in range(12)]
    embeddings = np.array([[(0.0, 1.0, 4.0)[c]] for c in classes], dtype=np.float32)
    monkeypatch.setattr(R, "load_cluster_embeddings", lambda conn, cluster_id, run_id: (
        ids, ["text"] * 12, embeddings, [0.5] * 12, [0.1] * 12, [False] * 12))
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    conn = _Conn()

    R.train_and_apply(conn, 2, "run", ids, classes, ["a", "b", "c"])

    ranked = np.sort(R.LogisticRegression(max_iter=1000, C=1.0).fit(embeddings, classes)
                     .predict_proba(embeddings), axis=1)
    assert (ranked[:, 1] - ranked[:, 0]).min() > 1e-3
    second = [p[3] for sql, p in conn.log if "INTO claim_clusters" in sql]
    assert second == pytest.approx(ranked[:, 1].tolist())


@pytest.fixture
def refine_main(monkeypatch, capsys):
    """Runs refine_clusters.main over fake runs; the returned call gives
    (exit code, stdout, stderr)."""
    def run(*extra, cluster="1", holders=(NEWEST_SEEDED, OLDER_ASSIGNED)):
        def answer(sql):
            if "FROM cluster_centroids" in sql and "created_at DESC" in sql:
                return [(NEWEST_SEEDED,)]
            return [(h,) for h in holders] if "FROM claim_clusters" in sql else []

        monkeypatch.setattr(R, "get_connection", lambda url: _Conn(answer))
        monkeypatch.setattr(R, "require_maintenance_session", lambda conn: None)
        monkeypatch.setattr(R, "auto_refine", lambda conn, cid, run_id: {"run_id": run_id})
        monkeypatch.setattr(R, "interactive_label", lambda conn, cid, run_id: ([], [], []))
        monkeypatch.setattr("sys.argv", ["refine_clusters.py", "--database-url",
                                         "postgres://u@localhost/x", "--cluster-id", cluster,
                                         *extra])
        code = 0
        try:
            R.main()
        except SystemExit as e:
            code = e.code
        return (code, *capsys.readouterr())
    return run


def test_refine_defaults_to_the_newest_run_and_names_it(refine_main):
    """claim_clusters keeps one row per claim, so a claim no later run
    assigned still names an older run; the newest run is the newest set of
    centroids, as for project_to_themes and theme_pipeline."""
    code, out, err = refine_main("--auto")
    assert code == 0 and json.loads(out) == {"run_id": NEWEST_SEEDED}
    assert NEWEST_SEEDED in err and "--run-id" in err

    code, out, err = refine_main("--auto", "--run-id", OLDER_ASSIGNED.upper())
    assert code == 0 and json.loads(out) == {"run_id": OLDER_ASSIGNED.upper()}
    assert NEWEST_SEEDED not in err


@pytest.mark.parametrize("mode", [(), ("--auto",)])
def test_refining_a_cluster_the_run_does_not_hold_fails_and_names_the_run_that_does(
        refine_main, mode):
    """An interactive refine writes its sub-clusters under a run id of their
    own, which is never the default."""
    code, out, err = refine_main(*mode, cluster="200", holders=(OLDER_ASSIGNED,))
    assert code == 1 and out == ""
    assert f"no claims in run {NEWEST_SEEDED}" in err and OLDER_ASSIGNED in err

    code, out, err = refine_main(*mode, cluster="200", holders=())
    assert code == 1 and "No run has it" in err


def test_discovery_on_a_run_with_no_assignment_names_the_missing_step(capsys):
    """A --seed-only run is the newest run and has no claim_clusters rows."""
    conn = _Conn(lambda sql: [(None,)] if "percentile_cont" in sql else
                 [(0,)] if "SELECT count(*)" in sql else [])
    with pytest.raises(SystemExit) as exit_:
        C.discover_new_clusters(conn, NEWEST_SEEDED)
    assert exit_.value.code == 1
    err = capsys.readouterr().err
    assert NEWEST_SEEDED in err and "--assign-only" in err


def test_discovery_reports_the_outliers_of_an_assigned_run():
    conn = _Conn(lambda sql: [(0.5,)] if "percentile_cont" in sql else
                 [(3, 7, 0.75)] if "GROUP BY" in sql else [(7,)])
    assert C.discover_new_clusters(conn, NEWEST_SEEDED) == {
        "threshold": 0.5, "outlier_count": 7,
        "outlier_distribution": [{"cluster_id": 3, "count": 7, "avg_distance": 0.75}]}

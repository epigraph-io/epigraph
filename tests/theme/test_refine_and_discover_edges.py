"""refine_clusters' interactive path and cluster_claims' discovery step, on the
inputs an operator can give them. No database: a recording connection."""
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


def test_refine_defaults_to_the_newest_run(monkeypatch, capsys):
    """claim_clusters keeps one row per claim, so a claim no later run
    assigned still names an older run; the newest run is the newest set of
    centroids, as for project_to_themes and theme_pipeline."""
    def answer(sql):
        if "FROM cluster_centroids" in sql and "created_at DESC" in sql:
            return [(NEWEST_SEEDED,)]
        return [(OLDER_ASSIGNED,)] if "FROM claim_clusters" in sql else []

    monkeypatch.setattr(R, "get_connection", lambda url: _Conn(answer))
    monkeypatch.setattr(R, "require_maintenance_session", lambda conn: None)
    monkeypatch.setattr(R, "auto_refine", lambda conn, cluster_id, run_id: {"run_id": run_id})
    argv = ["refine_clusters.py", "--database-url", "postgres://u@localhost/x",
            "--auto", "--cluster-id", "1"]

    monkeypatch.setattr("sys.argv", argv)
    R.main()
    assert json.loads(capsys.readouterr().out) == {"run_id": NEWEST_SEEDED}

    monkeypatch.setattr("sys.argv", [*argv, "--run-id", OLDER_ASSIGNED])
    R.main()
    assert json.loads(capsys.readouterr().out) == {"run_id": OLDER_ASSIGNED}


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

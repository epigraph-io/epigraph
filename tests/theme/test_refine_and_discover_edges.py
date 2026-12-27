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


# -- discovery, against the database -----------------------------------------

def _seed_run(db, run_id, age_hours):
    with db.cursor() as cur:
        cur.execute("INSERT INTO cluster_centroids (cluster_run_id, cluster_id, umap_centroid, "
                    "claim_count, created_at) VALUES (%s, 0, %s::vector, 0, "
                    "now() - make_interval(hours => %s))",
                    (run_id, json.dumps([0.0] * 32), age_hours))
    db.commit()


def _assign(db, agent, run_id, age_hours, distances=(0.4,)):
    with db.cursor() as cur:
        for i, distance in enumerate(distances):
            content = f"discover-{run_id}-{i}"
            cur.execute("INSERT INTO claims (content, content_hash, truth_value, agent_id) "
                        "VALUES (%s, sha256(%s::bytea), 0.5, %s) RETURNING id",
                        (content, content, agent))
            cur.execute("INSERT INTO claim_clusters (claim_id, cluster_id, centroid_distance, "
                        "second_centroid_dist, boundary_ratio, silhouette_score, cluster_run_id, "
                        "computed_at) VALUES (%s, 0, %s, 0.5, 0.8, 0.2, %s, "
                        "now() - make_interval(hours => %s))",
                        (cur.fetchone()[0], distance, run_id, age_hours))
    db.commit()


def _refusal(conn, run_id, capsys, **kwargs):
    with pytest.raises(SystemExit) as exit_:
        C.discover_new_clusters(conn, run_id, **kwargs)
    assert exit_.value.code == 1
    return capsys.readouterr().err


def test_discovery_on_the_newest_seeded_run_names_the_missing_step(
        db, script_db, seed_agent, capsys):
    """A --seed-only run is the newest run; the assignments are the previous run's."""
    _seed_run(db, OLDER_ASSIGNED, 5)
    _assign(db, seed_agent, OLDER_ASSIGNED, 4)
    _seed_run(db, NEWEST_SEEDED, 1)
    err = _refusal(script_db, NEWEST_SEEDED, capsys)
    assert f"--assign-only --run-id {NEWEST_SEEDED}" in err


def test_discovery_on_a_run_a_later_seed_replaced_suggests_no_assignment(
        db, script_db, seed_agent, capsys):
    _seed_run(db, OLDER_ASSIGNED, 5)
    _seed_run(db, NEWEST_SEEDED, 2)
    _assign(db, seed_agent, NEWEST_SEEDED, 1)
    err = _refusal(script_db, OLDER_ASSIGNED, capsys)
    assert f"replaced by run {NEWEST_SEEDED}" in err and "--assign-only" not in err

    # Replaced although the later run has no assignment either.
    with db.cursor() as cur:
        cur.execute("DELETE FROM claim_clusters")
    db.commit()
    err = _refusal(script_db, OLDER_ASSIGNED, capsys)
    assert f"replaced by run {NEWEST_SEEDED}" in err and "--assign-only" not in err


def test_discovery_on_a_run_whose_claims_were_all_refined_suggests_no_assignment(
        db, script_db, seed_agent, capsys):
    """A refined run has assignments and no centroids, so the base run is
    still the newest set of centroids."""
    refined = "aaaaaaaa-0000-0000-0000-000000000003"
    _seed_run(db, NEWEST_SEEDED, 2)
    _assign(db, seed_agent, refined, 1)
    err = _refusal(script_db, NEWEST_SEEDED, capsys)
    assert f"replaced by run {refined}" in err and "--assign-only" not in err


def test_discovery_after_an_assignment_that_found_no_claim_does_not_repeat_it(capsys):
    conn = _Conn(lambda sql: [(None,)] if "percentile_cont" in sql else [])
    err = _refusal(conn, NEWEST_SEEDED, capsys, just_assigned=True)
    assert "no claim has an embedding" in err and "--assign-only" not in err


def test_discovery_accepts_a_threshold_of_zero(db, script_db, seed_agent):
    _seed_run(db, NEWEST_SEEDED, 2)
    _assign(db, seed_agent, NEWEST_SEEDED, 1, distances=(0.0, 0.0))
    assert C.discover_new_clusters(script_db, NEWEST_SEEDED) == {
        "threshold": 0.0, "outlier_count": 0, "outlier_distribution": []}


def test_discovery_reports_the_outliers_of_an_assigned_run():
    conn = _Conn(lambda sql: [(0.5,)] if "percentile_cont" in sql else
                 [(3, 7, 0.75)] if "GROUP BY" in sql else [(7,)])
    assert C.discover_new_clusters(conn, NEWEST_SEEDED) == {
        "threshold": 0.5, "outlier_count": 7,
        "outlier_distribution": [{"cluster_id": 3, "count": 7, "avg_distance": 0.75}]}

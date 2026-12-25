"""refine_clusters' interactive path, on the
inputs an operator can give them. No database: a recording connection."""

import numpy as np
import pytest

from scripts import refine_clusters as R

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

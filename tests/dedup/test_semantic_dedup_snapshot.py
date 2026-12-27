"""compute_semantic_dedup.py's snapshot holds public claims only.

The snapshot is a file read without a viewer, so each id, label and count in it,
and each link between two of its claims, comes from claims every viewer may
read. Drives the real script against the migrated test database, as the
maintenance login in CI (tests/db_roles.py), which reads every row: what keeps a
row out is the script's own filter. Fixtures write as the superuser, and delete
their own rows only.
"""
from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import uuid

import psycopg2
import pytest

from tests import db_roles
from tests.dedup.test_fuzzy_dedup_retraction import REPO_ROOT, TEST_DSN, db  # noqa: F401

SCRIPT = REPO_ROOT / "scripts" / "compute_semantic_dedup.py"
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import compute_semantic_dedup as csd  # noqa: E402

# A test table is small, so the planner would sort it. With both off, the
# vector index is the only way to serve the neighbour query's ORDER BY.
INDEX_ONLY = "-c enable_seqscan=off -c enable_sort=off"


class Corpus:
    def __init__(self, conn):
        self.conn = conn
        self.ids: list[str] = []
        self.agent = str(uuid.uuid4())
        self.group = str(uuid.uuid4())
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO agents (id, public_key, role, state) VALUES (%s, "
                "sha256(%s::bytea), 'researcher', 'active')",
                (self.agent, self.agent),
            )
            cur.execute(
                "INSERT INTO groups (id, display_name, did_key, public_key, kind, "
                "                    created_by_agent_id) "
                "VALUES (%s, 'snapshot', 'did:test:team:' || %s, sha256(%s::bytea), 'team', %s)",
                (self.group, self.group, self.group, self.agent),
            )
        conn.commit()

    def claim(self, axis: int, degrees: float = 0, visibility: str = "public") -> str:
        """A claim whose vector lies in the plane of `axis` and the next one:
        cosine similarity is cos(difference in degrees) within a plane, 0 across."""
        v = [0.0] * 1536
        v[axis], v[axis + 1] = math.cos(math.radians(degrees)), math.sin(math.radians(degrees))
        cid = str(uuid.uuid4())
        with self.conn.cursor() as cur:
            cur.execute(
                "INSERT INTO claims (id, content, content_hash, agent_id, owner_group_id, "
                "                    visibility, embedding) "
                "VALUES (%s, %s, sha256(%s::bytea), %s, %s, %s, %s::vector)",
                (cid, f"text {cid}", cid, self.agent, self.group, visibility,
                 "[" + ",".join(f"{x:.6f}" for x in v) + "]"),
            )
        self.conn.commit()
        self.ids.append(cid)
        return cid

    def mark_as_report(self, cid: str) -> None:
        with self.conn.cursor() as cur:
            cur.execute(
                "INSERT INTO bug_report_intake_marks "
                "(claim_id, reporter_id, intake_group_id, submitted_at, filed_labels) "
                "VALUES (%s, %s, %s, now(), ARRAY['bug-report'])",
                (cid, self.agent, self.group),
            )
        self.conn.commit()

    def drop(self) -> None:
        self.conn.rollback()
        with self.conn.cursor() as cur:
            cur.execute("DELETE FROM bug_report_intake_marks WHERE claim_id = ANY(%s::uuid[])",
                        (self.ids,))
            cur.execute("DELETE FROM edges WHERE source_id = ANY(%s::uuid[]) "
                        "OR target_id = ANY(%s::uuid[])", (self.ids, self.ids))
            cur.execute("DELETE FROM claims WHERE id = ANY(%s::uuid[])", (self.ids,))
            cur.execute("SET LOCAL epigraph.allow_group_delete = 'yes'")
            cur.execute("DELETE FROM groups WHERE id = %s", (self.group,))
            cur.execute("DELETE FROM agents WHERE id = %s", (self.agent,))
        self.conn.commit()


@pytest.fixture
def corpus(db):  # noqa: F811
    made = Corpus(db)
    yield made
    made.drop()


def snapshot(tmp_path, *argv, pgoptions: str = "") -> tuple[dict, str]:
    """Run the script; return the parsed snapshot and the file's raw text."""
    out = tmp_path / "semantic-dedup.json"
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--output", str(out),
         "--database-url", db_roles.script_dsn(TEST_DSN), *argv],
        capture_output=True, text=True, cwd=str(REPO_ROOT / "scripts"),
        env={**os.environ, "PGOPTIONS": pgoptions},
    )
    assert proc.returncode == 0, proc.stderr
    raw = out.read_text()
    return json.loads(raw), raw


def groups_of(snap: dict, ids) -> list[set]:
    return [set(g["members"]) for g in snap["groups"] if set(g["members"]) & set(ids)]


def test_only_public_claims_are_grouped_and_named(corpus, tmp_path):
    public = [corpus.claim(710), corpus.claim(710)]
    mixed = [corpus.claim(720), corpus.claim(720, visibility="group")]
    private = [corpus.claim(730, visibility="group"), corpus.claim(730, visibility="group")]

    snap, raw = snapshot(tmp_path)

    assert groups_of(snap, corpus.ids) == [set(public)]
    for cid in [mixed[1], *private]:
        assert cid not in raw
    group = next(g for g in snap["groups"] if set(g["members"]) == set(public))
    assert group["label"] == f"text {group['rep']}"
    assert snap["threshold"] == 0.95


def test_the_counts_are_over_public_claims(corpus, tmp_path):
    before, _ = snapshot(tmp_path)
    for visibility in ("public", "public", "group", "group", "group"):
        corpus.claim(710, visibility=visibility)

    after, _ = snapshot(tmp_path)

    added = {k: after[k] - before[k] for k in ("n_claims", "n_groups_with_dupes", "n_dup_claims")}
    assert added == {"n_claims": 2, "n_groups_with_dupes": 1, "n_dup_claims": 2}


def test_two_public_claims_are_not_linked_through_another(corpus, tmp_path):
    """15 degrees is within 0.95 (0.966), 30 is not (0.866)."""
    ends = [corpus.claim(710, 0), corpus.claim(710, 30)]
    corpus.claim(710, 15, visibility="group")
    # Control: the same chain with a public middle is one group.
    linked = [corpus.claim(720, d) for d in (0, 15, 30)]

    snap, _ = snapshot(tmp_path)

    assert groups_of(snap, ends) == []
    assert groups_of(snap, linked) == [set(linked)]


def test_other_claims_take_no_neighbour_slot(corpus, tmp_path):
    """Two public claims whose nearest neighbours are all non-public still pair
    up at --top-k 1."""
    pair = [corpus.claim(710, 0), corpus.claim(710, 10)]
    for degrees in (1, 9):
        corpus.claim(710, degrees, visibility="group")

    snap, _ = snapshot(tmp_path, "--top-k", "1")

    assert groups_of(snap, pair) == [set(pair)]


def test_a_filed_bug_report_stays_out_as_in_every_stored_label(corpus, tmp_path):
    pair = [corpus.claim(710), corpus.claim(710)]
    report = corpus.claim(710)
    snap, _ = snapshot(tmp_path)
    assert groups_of(snap, pair) == [{*pair, report}]  # calibration: not marked yet

    corpus.mark_as_report(report)
    snap, raw = snapshot(tmp_path)

    assert groups_of(snap, pair) == [set(pair)]
    assert report not in raw


def test_a_crowd_of_other_claims_does_not_hide_a_public_pair(corpus, tmp_path):
    """80 rows that are not public lie nearer to each of the two than the other
    one does, twice what a plain scan of the vector index returns."""
    pair = [corpus.claim(710, 0), corpus.claim(710, 10)]
    for i in range(80):
        corpus.claim(710, 1 + i / 10, visibility="group")

    snap, _ = snapshot(tmp_path, pgoptions=INDEX_ONLY)
    assert groups_of(snap, pair) == [set(pair)]

    # Calibration: under these settings the search does run on the index.
    conn = psycopg2.connect(db_roles.script_dsn(TEST_DSN), options=INDEX_ONLY)
    try:
        csd.configure_vector_scan(conn)
        with conn.cursor() as cur:
            cur.execute("EXPLAIN " + csd.NEIGHBOUR_SQL, (pair[0], pair[0], 8))
            plan = "\n".join(r[0] for r in cur.fetchall())
    finally:
        conn.close()
    assert "Index Scan using idx_claims_embedding_hnsw" in plan, plan


def test_reports_between_two_public_claims_do_not_hide_the_pair(corpus, tmp_path):
    """More filed reports than --top-k lie between them. They are public, so
    they are dropped after the LIMIT."""
    pair = [corpus.claim(710, 0), corpus.claim(710, 10)]
    for i in range(20):
        corpus.mark_as_report(corpus.claim(710, 1 + i / 3))

    for pgoptions in ("", INDEX_ONLY):
        snap, _ = snapshot(tmp_path, pgoptions=pgoptions)
        assert groups_of(snap, pair) == [set(pair)]


def test_the_snapshot_counts_the_searches_that_ended_early(corpus, tmp_path, monkeypatch, capsys):
    pair = [corpus.claim(710), corpus.claim(710)]
    out = tmp_path / "semantic-dedup.json"
    monkeypatch.setattr(sys, "argv", [
        str(SCRIPT), "--output", str(out), "--top-k", "1",
        "--database-url", db_roles.script_dsn(TEST_DSN),
    ])
    for ended_early in (True, False):
        monkeypatch.setattr(
            csd, "neighbours", lambda _cur, cid, *_: ([], ended_early and cid in pair)
        )
        assert csd.main() == 0
        counted = 2 if ended_early else 0
        assert json.loads(out.read_text())["n_short_walks"] == counted
        assert (f"{counted} claims: the neighbour search ended" in capsys.readouterr().err) == ended_early


def test_two_public_claims_are_not_linked_through_a_filed_report(corpus, tmp_path):
    ends = [corpus.claim(710, 0), corpus.claim(710, 30)]
    corpus.mark_as_report(corpus.claim(710, 15))

    snap, _ = snapshot(tmp_path)

    assert groups_of(snap, ends) == []


def test_a_claim_narrowed_during_the_walk_is_left_out_of_its_group(corpus, db):  # noqa: F811
    public = [corpus.claim(710), corpus.claim(710)]
    narrowed = corpus.claim(710, visibility="group")
    uf = csd.UnionFind()
    for cid in (public[1], narrowed):
        uf.union(public[0], cid)

    groups, n_groups, n_claims = csd.materialize_groups(db, uf)

    assert [set(g["members"]) for g in groups] == [set(public)]
    assert (n_groups, n_claims) == (1, 2)

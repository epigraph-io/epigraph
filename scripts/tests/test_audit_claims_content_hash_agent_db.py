"""DB arm: a failed build of the content-hash index is not taken for the index.

A CREATE UNIQUE INDEX CONCURRENTLY that meets a duplicate fails and leaves an
INVALID index behind. `audit_claims_content_hash_agent.py --apply-constraint
partial` then read "already present" and exited 0. Here a real failed build
leaves a real invalid index.

It creates and drops an index on `claims`, so it runs only with
EPIGRAPH_PYTEST_REQUIRE_DB=1, which declares the database that
DEDUP_TEST_DATABASE_URL names disposable (.github/workflows/ci.yml, job
`python`). The script runs on the fixture login: the DDL needs the owner of
`claims`, which the maintenance test login is not.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

if os.environ.get("EPIGRAPH_PYTEST_REQUIRE_DB") != "1":
    pytest.skip("builds an index on claims; only with EPIGRAPH_PYTEST_REQUIRE_DB=1",
                allow_module_level=True)

import psycopg2  # noqa: E402

SCRIPT = Path(__file__).resolve().parents[1] / "audit_claims_content_hash_agent.py"
INDEX = "uq_claims_content_hash_agent_current"
TEST_DSN = os.environ["DEDUP_TEST_DATABASE_URL"]


def _script(*argv):
    return subprocess.run([sys.executable, str(SCRIPT), "--database-url", TEST_DSN, *argv],
                          capture_output=True, text=True, timeout=300)


def _valid(cur):
    """The index's indisvalid, or None when there is no such index."""
    cur.execute("SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(%s)", (INDEX,))
    row = cur.fetchone()
    return row and row[0]


@pytest.fixture
def duplicate():
    """(cursor, id of one of two live claims with the same content and agent)."""
    # MAINTENANCE-DSN-EXEMPT: a test fixture on CI's disposable database (see
    # the module doc), not an operator script.
    conn = psycopg2.connect(TEST_DSN)
    conn.autocommit = True
    cur = conn.cursor()
    assert _valid(cur) is None, f"{INDEX} already exists: this test would drop it"
    agent, ids = str(uuid.uuid4()), []
    cur.execute("INSERT INTO agents (id, public_key, display_name) VALUES (%s, %s, 'audit-db')",
                (agent, psycopg2.Binary(os.urandom(32))))
    try:
        for _ in range(2):
            cur.execute("INSERT INTO claims (content, content_hash, truth_value, agent_id) "
                        "VALUES (%s, sha256(%s::bytea), 0.5, %s) RETURNING id::text",
                        (agent, agent, agent))
            ids.append(cur.fetchone()[0])
        yield cur, ids[0]
    finally:
        cur.execute(f"DROP INDEX IF EXISTS {INDEX}")
        cur.execute("DELETE FROM claims WHERE agent_id = %s", (agent,))
        cur.execute("DELETE FROM agents WHERE id = %s", (agent,))
        conn.close()


def test_an_invalid_index_is_refused_until_it_is_dropped(duplicate):
    cur, one = duplicate
    with pytest.raises(psycopg2.errors.UniqueViolation):
        cur.execute(f"CREATE UNIQUE INDEX CONCURRENTLY {INDEX} "
                    "ON claims (content_hash, agent_id) WHERE is_current")
    assert _valid(cur) is False, "the premise: the failed build left an invalid index"
    cur.execute("DELETE FROM claims WHERE id = %s", (one,))

    report = json.loads(_script("--json").stdout)
    assert (report["partial_index_present"], report["partial_index_invalid"]) == (False, True)

    proc = _script("--apply-constraint", "partial")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "INVALID" in proc.stderr and f"DROP INDEX CONCURRENTLY {INDEX}" in proc.stderr
    assert "already present" not in proc.stdout

    cur.execute(f"DROP INDEX CONCURRENTLY {INDEX}")
    proc = _script("--apply-constraint", "partial")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _valid(cur) is True

    proc = _script("--apply-constraint", "partial")
    assert proc.returncode == 0 and "already present" in proc.stdout, proc.stdout + proc.stderr

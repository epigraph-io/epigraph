"""`audit_claims_content_hash_agent.py --apply-constraint` reaches its DDL.

It used to crash on every clean table: the report's reads left a transaction
open, and psycopg2 refuses to turn autocommit on inside one. The connection
here keeps that one rule of psycopg2's; no database is involved, so the DDL
itself is not executed. That a session seeing a subset is refused before the
safety check counts anything is test_maintenance_session.py; an INVALID index is
test_audit_claims_content_hash_agent_db.py.
"""
from __future__ import annotations

import sys
from pathlib import Path

import psycopg2
import pytest

SCRIPTS = Path(__file__).resolve().parents[1]
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import audit_claims_content_hash_agent as audit  # noqa: E402


class _Conn:
    """A maintenance session with `excess` live duplicate rows."""

    def __init__(self, excess):
        self.excess, self.in_transaction, self._autocommit = excess, False, False
        self.ddl = []  # (statement, whether it ran in a transaction)

    @property
    def autocommit(self):
        return self._autocommit

    @autocommit.setter
    def autocommit(self, value):
        if self.in_transaction:
            raise psycopg2.ProgrammingError("set_session cannot be used inside a transaction")
        self._autocommit = value

    @property
    def connection(self):
        return self

    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.in_transaction = not self._autocommit
        self.rows = {
            "SELECT current_database()": [("scratch",)],
            audit.Q_CONSTRAINT_PRESENT: [(False,)],
            audit.Q_INDEX_VALID: [],
            audit.Q_MIGRATION_013: [(13, "unique", True)],
            audit.Q_TOTALS: [(5, 5)],
            audit.Q_FULL_BLOCKERS: [(self.excess, self.excess)],
            audit.Q_PARTIAL_BLOCKERS: [(self.excess, self.excess)],
            audit.Q_TELEMETRY_SPLIT: [],
            audit.Q_FK_FANOUT: [],
        }.get(sql)
        if self.rows is None:
            if "relrowsecurity" in sql:
                self.rows = [(True, True, True)]
            else:
                assert sql.startswith(("CREATE", "ALTER")), sql
                self.ddl.append((sql, self.in_transaction))

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return self.rows

    def rollback(self):
        self.in_transaction = False

    def close(self):
        pass


def _main(monkeypatch, conn):
    monkeypatch.setattr(audit.psycopg2, "connect", lambda *a, **k: conn)
    monkeypatch.setattr(sys, "argv", [
        "audit", "--database-url", "postgres://nobody@127.0.0.1:1/never_test",
        "--apply-constraint", "partial"])
    return audit.main()


def test_a_clean_table_gets_the_index_outside_a_transaction(monkeypatch):
    conn = _Conn(excess=0)
    assert _main(monkeypatch, conn) == 0
    [(ddl, in_transaction)] = conn.ddl
    assert ddl.startswith(f"CREATE UNIQUE INDEX CONCURRENTLY {audit.PARTIAL_INDEX} "), ddl
    assert not in_transaction, "CREATE INDEX CONCURRENTLY fails inside a transaction"


def test_live_duplicates_still_block_it(monkeypatch, capsys):
    conn = _Conn(excess=2)
    assert _main(monkeypatch, conn) == 1
    assert conn.ddl == []
    assert "REFUSING to apply: 2 rows" in capsys.readouterr().err


@pytest.mark.parametrize("shape", ["full", "partial"])
def test_the_transaction_is_closed_for_either_shape(shape):
    conn = _Conn(excess=0)
    with conn.cursor() as cur:
        report = audit.collect(cur)
    assert conn.in_transaction, "the premise: the reads leave a transaction open"
    assert audit.apply_constraint(conn, shape, report) == 0
    assert [t for _, t in conn.ddl] == [False]

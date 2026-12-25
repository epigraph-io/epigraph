"""DB arm: schema_diff.py between two throwaway databases on the test server.

Each side is created here, from the same statements, and one side is then
changed. The shared `_test` database is only read: compared with a small one,
its own printed differences are an accepted list that makes the next run pass.
"""
from __future__ import annotations

import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

REQUIRE_DB = os.environ.get("EPIGRAPH_PYTEST_REQUIRE_DB") == "1"


def _unavailable(reason: str, **kw):
    if REQUIRE_DB:
        pytest.fail(f"EPIGRAPH_PYTEST_REQUIRE_DB=1 but {reason}", pytrace=False)
    pytest.skip(reason, **kw)


try:
    import psycopg2
except ImportError:
    _unavailable("psycopg2 is not installed", allow_module_level=True)

SCRIPT = Path(__file__).resolve().parents[1] / "schema_diff.py"
sys.path.insert(0, str(SCRIPT.parent))

import schema_diff as sd  # noqa: E402

TEST_DSN = os.environ.get("DEDUP_TEST_DATABASE_URL", "")
if not (TEST_DSN.rstrip("/").endswith("_test") or "/_sqlx_test" in TEST_DSN):
    _unavailable("DEDUP_TEST_DATABASE_URL must name a database ending in `_test`",
                 allow_module_level=True)

SCHEMA = """
    CREATE TABLE _sqlx_migrations (version bigint PRIMARY KEY);
    CREATE TABLE t (id uuid PRIMARY KEY, w varchar(10), n varchar(10) DEFAULT 'x', CONSTRAINT n_set CHECK (n <> ''));
    CREATE INDEX t_n ON t (n);
    ALTER TABLE t ENABLE ROW LEVEL SECURITY;
    CREATE POLICY t_read ON t FOR SELECT USING (n = 'x');
    CREATE FUNCTION f(uuid) RETURNS int LANGUAGE sql AS 'SELECT 1';
    CREATE FUNCTION tg() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
    CREATE TRIGGER t_tg BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION tg();
    CREATE VIEW v WITH (security_invoker = true) AS SELECT id FROM t;
    CREATE TYPE mood AS ENUM ('calm', 'wary');
    CREATE TABLE g (id int PRIMARY KEY, twice int GENERATED ALWAYS AS (id * 2) STORED);
"""

# (statement on the target, the first three fields of the one line it causes)
CHANGES = [
    ("ALTER TABLE t ADD COLUMN extra int", "extra\tcolumn\tt.extra"),
    ("ALTER TABLE t DROP COLUMN w", "missing\tcolumn\tt.w"),
    ("ALTER TABLE t ALTER COLUMN w TYPE varchar(20)", "changed\tcolumn\tt.w"),
    ("ALTER TABLE t ALTER COLUMN n SET NOT NULL", "changed\tcolumn\tt.n"),
    ("ALTER TABLE t ALTER COLUMN n DROP DEFAULT", "changed\tcolumn\tt.n"),
    ("ALTER TABLE t DROP CONSTRAINT n_set", "missing\tconstraint\tt.n_set"),
    ("ALTER TABLE t DROP CONSTRAINT n_set, ADD CONSTRAINT n_set CHECK (n <> '') NOT VALID",
     "changed\tconstraint\tt.n_set"),
    ("DROP INDEX t_n", "missing\tindex\tt.t_n"),
    ("ALTER TABLE t DISABLE ROW LEVEL SECURITY", "changed\trow security\tt"),
    ("ALTER POLICY t_read ON t USING (true)", "changed\tpolicy\tt.t_read"),
    ("CREATE OR REPLACE FUNCTION f(uuid) RETURNS int LANGUAGE sql AS 'SELECT 2'",
     "changed\tfunction\tpublic.f(uuid)"),
    ("ALTER FUNCTION f(uuid) SECURITY DEFINER", "changed\tfunction\tpublic.f(uuid)"),
    ("ALTER TABLE t DISABLE TRIGGER t_tg", "changed\ttrigger\tt.t_tg"),
    ("CREATE OR REPLACE VIEW v WITH (security_invoker = true) AS SELECT id FROM t WHERE n = 'x'", "changed\tview\tv"),
    ("ALTER VIEW v RESET (security_invoker)", "changed\tview\tv"),
    ("ALTER TYPE mood ADD VALUE 'cross'", "changed\tenum\tmood"),
    ("ALTER TABLE g ALTER COLUMN twice DROP EXPRESSION", "changed\tcolumn\tg.twice"),
    ("ALTER TABLE t ALTER COLUMN id SET DEFAULT gen_random_uuid()", "changed\tcolumn\tt.id"),
    ("CREATE EXTENSION pg_trgm", "extra\textension\tpg_trgm"),
    ("CREATE TABLE u (id int PRIMARY KEY)", "extra\ttable\tu"),
]


def dsn_of(name: str) -> str:
    return TEST_DSN.rpartition("/")[0] + "/" + name


def execute(dsn: str, sql: str) -> None:
    # MAINTENANCE-DSN-EXEMPT: a test fixture on throwaway databases of the
    # test server (see no_unmaintained_dsn.rs).
    conn = psycopg2.connect(dsn)
    try:
        conn.autocommit = True
        with conn.cursor() as cur:
            cur.execute(sql)
    finally:
        conn.close()


@pytest.fixture
def pair():
    """`(target DSN, reference DSN)`: two databases of one schema."""
    names = [f"schema_diff_{uuid.uuid4().hex[:12]}_{side}_test" for side in ("t", "r")]
    made = []
    try:
        for name in names:
            execute(TEST_DSN, f'CREATE DATABASE "{name}" TEMPLATE template0')
            made.append(name)
            execute(dsn_of(name), SCHEMA)
        yield tuple(map(dsn_of, names))
    finally:
        for name in made:
            execute(TEST_DSN, f'DROP DATABASE "{name}" WITH (FORCE)')


def compare(target: str, reference: str, accepted: Path, *args: str):
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--accepted", str(accepted), *args],
        env={**os.environ, "SCHEMA_DIFF_TARGET_DSN": target,
             "SCHEMA_DIFF_REFERENCE_DSN": reference},
        capture_output=True, text=True, timeout=120,
    )


def printed(r) -> list[str]:
    return [line for line in r.stdout.splitlines() if not line.startswith("#")]


def test_two_builds_of_one_schema_are_equal(pair, tmp_path):
    accepted = tmp_path / "accepted"
    accepted.write_text("")
    r = compare(*pair, accepted)
    assert (r.returncode, printed(r)) == (0, []), r


@pytest.mark.parametrize("sql,expected", CHANGES)
def test_each_kind_of_change_is_one_line(pair, tmp_path, sql, expected):
    execute(pair[0], sql)
    accepted = tmp_path / "accepted"
    accepted.write_text("")
    r = compare(*pair, accepted)
    assert r.returncode == 1, r
    (line,) = printed(r)
    assert line.rpartition("\t")[0] == expected

    accepted.write_text(f"# reviewed\n{line}\n")
    assert compare(*pair, accepted).returncode == 0
    accepted.write_text(f"{expected}\t*\n")
    r = compare(*pair, accepted)
    assert r.returncode == 0 and f"pin it as: {line}" in r.stdout, r
    accepted.write_text(f"{expected}\t000000000000\n")
    r = compare(*pair, accepted)
    assert r.returncode == 1 and printed(r) == [line], "another definition is not accepted"


def test_the_server_refuses_a_write_of_the_script(pair, monkeypatch):
    write = "INSERT INTO public._sqlx_migrations VALUES (1) RETURNING NULL, 'x', 'y'"
    monkeypatch.setitem(sd.QUERIES, "table", write)
    # 25006: read_only_sql_transaction
    with pytest.raises(sd.NotCompared, match="25006"):
        sd.read_side(psycopg2, "target", pair[0])


def test_a_database_is_not_its_own_reference(pair, tmp_path):
    accepted = tmp_path / "accepted"
    accepted.write_text("")
    # Spelled apart, so that only the server can tell.
    r = compare(pair[0], pair[0] + "?application_name=x", accepted)
    assert r.returncode == 2 and "same database" in r.stderr, r


def test_a_side_the_migrator_did_not_build_is_refused(pair, tmp_path):
    execute(pair[1], "DROP TABLE _sqlx_migrations")
    accepted = tmp_path / "accepted"
    accepted.write_text("")
    r = compare(*pair, accepted)
    assert r.returncode == 2 and "reference was not built" in r.stderr, r


def test_the_migrated_schema_is_read_whole_and_its_lines_are_accepted_back(pair, tmp_path):
    accepted = tmp_path / "accepted"
    accepted.write_text("")
    r = compare(TEST_DSN, pair[1], accepted)
    assert r.returncode == 1, r.stderr
    lines = printed(r)
    assert any(line.startswith("extra\ttable\tclaims\t") for line in lines)
    assert any(line.startswith("extra\tfunction\tpublic.epigraph_bypass()\t") for line in lines)
    accepted.write_text("\n".join(lines) + "\n")
    assert compare(TEST_DSN, pair[1], accepted).returncode == 0

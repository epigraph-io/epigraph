"""Writing scripts refuse a session row-level security narrows (backlog 62bdae04).

On a login that does not bypass row-level security a corpus-wide UPDATE matches
only the visible rows, and the script used to exit 0. Every script that writes
now calls `maintenance_dsn.require_maintenance_session` on its connection
before any other statement. Three layers:

* the probe's verdict table, on a scripted cursor;
* each writing script, run in its writing mode on a connection whose probe
  answers "not bypassing": it exits non-zero with the refusal and issues NO
  statement but the probe's. A dry run warns that it sees a subset and goes
  on to its ordinary reads (so a read-only login still works);
* a ratchet: a script holding a SQL write either calls the probe or is listed
  below with the reason it does not. It matches SQL text, so it misses SQL
  assembled with `+=`, `join` or `sql.SQL(...) + ...`, a comment inside a
  statement, CALL, DDL, SELECT INTO, SQL read from a file, and a write done by
  a database function the SQL merely SELECTs. Nor does it see whether the
  probe's call is reached and comes first: that is what the runs are for, so
  it also requires a run.

The probe against a real database, on the application role and on the
maintenance login, is tests/theme/test_theme_cap_split.py
(`test_a_session_under_row_security_is_refused` and the ones after it).
"""
from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import maintenance_dsn as md  # noqa: E402

REFUSAL = "does not bypass row-level security"


# --- the verdict ------------------------------------------------------------


class _Conn:
    """Answers the probe's statements; records whether the second was asked."""

    def __init__(self, rls, privileged, has_fn, bypass=None):
        self.first, self.bypass = (rls, privileged, has_fn), bypass
        self.asked_bypass = self.rolled_back = False

    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        if sql.strip() == "SELECT public.epigraph_bypass()":
            self.asked_bypass = True
            self.answer = (self.bypass,)
        else:
            assert "relrowsecurity" in sql, sql
            # BYPASSRLS and superuser apply to the current role, not the login.
            assert "rolname = current_user" in sql, sql
            self.answer = self.first

    def fetchone(self):
        return self.answer

    def rollback(self):
        self.rolled_back = True


@pytest.mark.parametrize("rls,privileged,has_fn,bypass,refused", [
    (True, False, True, False, True),    # an ordinary login
    (True, False, False, None, True),    # no epigraph_bypass(): nothing admits it
    (True, False, True, True, False),    # the maintenance login
    (True, True, True, None, False),     # superuser or BYPASSRLS
    (False, False, True, None, False),   # no row security on claims
])
def test_the_verdict_is_the_databases(rls, privileged, has_fn, bypass, refused):
    conn = _Conn(rls, privileged, has_fn, bypass)
    if refused:
        with pytest.raises(md.NotMaintenanceSession, match=REFUSAL) as err:
            md.require_maintenance_session(conn)
        assert "MAINTENANCE_DATABASE_URL" in str(err.value)
    else:
        md.require_maintenance_session(conn)
    assert conn.asked_bypass is (bypass is not None)
    assert conn.rolled_back, "the probe must not leave its transaction open"


def test_a_run_that_writes_nothing_is_warned(capsys):
    md.warn_unless_maintenance_session(_Conn(True, False, True, False))
    err = capsys.readouterr().err
    assert err.startswith("WARNING") and REFUSAL in err, err
    md.warn_unless_maintenance_session(_Conn(True, False, True, True))
    assert capsys.readouterr().err == "", "a session that sees everything is not warned"


def test_a_probe_that_fails_does_not_stop_a_run_that_writes_nothing(capsys):
    class Broken(_Conn):
        def execute(self, sql, params=None):
            raise RuntimeError("permission denied for function epigraph_bypass")

    conn = Broken(True, False, True)
    md.warn_unless_maintenance_session(conn)
    assert "could not tell" in capsys.readouterr().err
    assert conn.rolled_back, "a failed probe must not leave an aborted transaction"
    with pytest.raises(RuntimeError, match="permission denied"):
        md.require_maintenance_session(conn)  # a writing run still stops


# --- the scripts, on a session the probe refuses -----------------------------

_OTHER_SQL = 97
_BOOTSTRAP = r"""
import os, runpy, sys, types
import psycopg2

class Cursor:
    def __enter__(self): return self
    def __exit__(self, *exc): return False
    def close(self): pass
    def execute(self, sql, params=None):
        text = str(sql)
        if "relrowsecurity" in text:
            self.answer = (True, False, True)
        elif text.strip() == "SELECT public.epigraph_bypass()":
            self.answer = (False,)
        elif text.startswith("SET statement_timeout"):
            self.answer = None
        else:
            sys.stderr.write("OTHER-SQL " + " ".join(text.split())[:200] + "\n")
            sys.stderr.flush()
            os._exit(%d)
    def fetchone(self): return self.answer

class Conn:
    autocommit = False
    def cursor(self, *args, **kwargs): return Cursor()
    def commit(self): pass
    def rollback(self): pass
    def close(self): pass

psycopg2.connect = lambda *args, **kwargs: Conn()
# The real client checks its credential against the API when it is built; no
# test here may reach one.
sys.modules["_api_client"] = types.SimpleNamespace(EpiGraphClient=lambda **kwargs: None)
path = sys.argv[1]
sys.argv = sys.argv[1:]
sys.path.insert(0, %r)
runpy.run_path(path, run_name="__main__")
""" % (_OTHER_SQL, str(SCRIPTS))


def _run(script, argv, tmp_path):
    env = {k: v for k, v in os.environ.items()
           if k not in ("MAINTENANCE_DATABASE_URL", "DATABASE_URL")
           and not k.startswith(("PG", "EPIGRAPH_"))}
    argv = [a.replace("{tmp}", str(tmp_path)) for a in argv]
    return subprocess.run(
        [sys.executable, "-c", _BOOTSTRAP, str(SCRIPTS / script),
         "--database-url", "postgres://nobody@127.0.0.1:1/never_test", *argv],
        env=env, capture_output=True, text=True, timeout=180, cwd=str(tmp_path),
    )


_UUID = "00000000-0000-0000-0000-000000000001"
_MIGRATE = ["--frame-ids", _UUID, "--perspective-id", _UUID, "--source-agent-id", _UUID,
            "--limit", "1"]

# (script, argv of a run that writes, argv of one that does not, or None when
# every mode writes).
_WRITERS = [
    ("anchor_papers_to_themes.py", [], ["--dry-run"]),
    ("audit_claims_content_hash_agent.py", ["--apply-constraint", "partial"], []),
    ("backfill_intra_source_evidence_discount.py", ["--execute"], []),
    ("backfill_locality_tag.py", ["--execute"], []),
    ("backfill_source_strength.py", ["--execute"], []),
    ("cluster_claims.py", [], ["--discover-only"]),
    ("evidential_clustering.py", [], None),
    ("label_themes_llm.py", [], ["--dry-run"]),
    ("link_mass_function_evidence.py", ["--execute", "--undo-file", "{tmp}/undo.jsonl"], []),
    ("migrate_provenance_bba.py", ["--execute", "--manifest", "{tmp}/m.jsonl", *_MIGRATE], _MIGRATE),
    ("phase2_locality_tag_vocab_migration.py", ["--execute"], []),
    ("project_to_themes.py", [], None),
    ("refine_clusters.py", ["--auto", "--cluster-id", "1"], None),
    ("seed_themes_from_textbooks.py", [], ["--dry-run"]),
    ("split_theme.py", ["--theme-id", _UUID], ["--theme-id", _UUID, "--dry-run"]),
    ("theme_pipeline.py", ["grow"], ["discover"]),
    ("theme_pipeline.py", ["grow", "--from-run-id", _UUID],
     ["grow", "--dry-run", "--from-run-id", _UUID]),
    ("theme_pipeline.py", ["project", "--dry-run"], None),  # project ignores --dry-run
]


@pytest.mark.parametrize("script,argv", [w[:2] for w in _WRITERS],
                         ids=[f"{w[0]}-{'-'.join(w[1][:1])}" for w in _WRITERS])
def test_a_writing_run_refuses_before_any_other_statement(script, argv, tmp_path):
    proc = _run(script, argv, tmp_path)
    assert "OTHER-SQL" not in proc.stderr and proc.returncode != _OTHER_SQL, (
        f"{script} issued a statement on a session that sees a subset\n{proc.stderr[-2000:]}")
    assert proc.returncode != 0, f"{script} exited 0:\n{proc.stderr[-2000:]}"
    assert REFUSAL in proc.stderr, proc.stderr[-2000:]


@pytest.mark.parametrize("script,argv", [(w[0], w[2]) for w in _WRITERS if w[2] is not None],
                         ids=[w[0] for w in _WRITERS if w[2] is not None])
def test_a_run_that_writes_nothing_warns_and_goes_on(script, argv, tmp_path):
    proc = _run(script, argv, tmp_path)
    assert proc.stderr.count(REFUSAL) == 1, proc.stderr[-2000:]
    assert f"WARNING: this session {REFUSAL}" in proc.stderr, proc.stderr[-2000:]
    assert proc.returncode == _OTHER_SQL, (  # it went on to its reads
        f"{script} exited {proc.returncode}:\n{proc.stderr[-2000:]}")


# --- the ratchet -------------------------------------------------------------

# A table: a name, quoted or not, or a slot a format fills in ({}, {name}, %s).
_TABLE = r"(?:ONLY\s+)?[\w.{}%\"]+"
_WRITE = (
    r"(?:INSERT\s+INTO|DELETE\s+FROM|MERGE\s+INTO|TRUNCATE(?:\s+TABLE)?)\s+" + _TABLE
    + r"|COPY\s+" + _TABLE + r"\s*(?:\([^)]*\)\s*)?FROM\b"
    + r"|UPDATE\s+" + _TABLE + r"\s*(?:\*\s*)?(?:(?:AS\s+)?\w+\s+)?SET\b"
    # The table is concatenated on and SET comes in a later piece.
    + r"|UPDATE\s+(?:ONLY\s+)?\{\}"
)
# In capitals, anywhere in a string. In any case, only where a statement can
# begin: "to update the set" in a help text is not SQL.
_SQL_WRITE = re.compile(
    r"\b(?:" + _WRITE + r")|(?im:(?:^|[;()])\s*(?:EXPLAIN\s+ANALYZE\s+)?(?:" + _WRITE + r"))")
# psycopg2's COPY ... FROM, which holds no SQL text.
_WRITING_CALLS = {"copy_from"}


def _text(node):
    """A string expression as text, `{}` for each part only known at run time;
    None when `node` is not a string expression."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.JoinedStr):
        return "".join(_text(v) if isinstance(v, ast.Constant) else "{}" for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _text(node.left), _text(node.right)
        if left is None and right is None:
            return None
        return ("{}" if left is None else left) + ("{}" if right is None else right)
    return None


def _writes(tree):
    """Whether a script's source holds a SQL write."""
    prose = {id(n.value) for n in ast.walk(tree)
             if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and getattr(n.func, "attr", None) in _WRITING_CALLS:
            return True
        text = None if id(n) in prose else _text(n)
        if text and _SQL_WRITE.search(text):
            return True
    return False


@pytest.mark.parametrize("source", [
    'cur.execute("UPDATE claims SET x = 1")',
    'cur.execute("UPDATE claims AS c SET x = 1")',
    'cur.execute("update claims set x = 1")',
    'cur.execute("""\n    with d as (select 1)\n    delete from claims""")',
    'cur.execute("with d as (delete from claims returning id) select 1")',
    'cur.execute(\'UPDATE "claims" SET x = 1\')',
    'cur.execute(\'INSERT INTO "claims" (id) VALUES (1)\')',
    'cur.execute("UPDATE ONLY public.claims SET x = 1")',
    'cur.execute(f"UPDATE {t} SET x = 1")',
    'cur.execute(f"INSERT INTO {t} (id) VALUES (1)")',
    'cur.execute(f"DELETE FROM {t}")',
    'cur.execute(f"DELETE FROM {schema}.{t}")',
    'cur.execute("UPDATE " + t + " SET x = 1")',
    'cur.execute("UPDATE " + t)',
    'cur.execute("DELETE FROM " + t)',
    'cur.execute("DELETE FROM %s" % t)',
    'cur.execute("INSERT INTO {}".format(t))',
    'cur.execute(sql.SQL("INSERT INTO {} VALUES (1)").format(sql.Identifier(t)))',
    'cur.execute("MERGE INTO claims USING s ON true WHEN MATCHED THEN DELETE")',
    'cur.execute("TRUNCATE claims")',
    'cur.execute("truncate table claims")',
    'cur.copy_expert("COPY claims (id, content) FROM STDIN", f)',
    'cur.copy_from(f, "claims")',
])
def test_the_ratchet_sees_these_writes(source):
    assert _writes(ast.parse(source)), source


@pytest.mark.parametrize("source", [
    '"""UPDATE claims SET x = 1"""',  # a docstring
    'cur.execute("SELECT id FROM claims FOR UPDATE")',
    'cur.execute("SELECT updated_at FROM claims")',
    'cur.copy_expert("COPY claims (id) TO STDOUT", f)',
    'p.add_argument("--x", help="also update the label set of each theme")',
    'print("nothing to delete from " + t)',
])
def test_the_ratchet_does_not_see_a_read_as_a_write(source):
    assert not _writes(ast.parse(source)), source


# script -> why it holds a SQL write and does not call the probe.
_EXEMPT = {
    "run_assessment_worker.py":
        "its only write is a status UPDATE by id on assessment_queue, a table no migration here "
        "creates or puts under row security",
}


def _sql_writers():
    out = {}
    for path in sorted(SCRIPTS.rglob("*.py")):
        if "__pycache__" in path.parts or "tests" in path.parts:
            continue
        tree = ast.parse(path.read_text(), filename=str(path))
        if _writes(tree):
            out[str(path.relative_to(SCRIPTS))] = any(
                isinstance(n, ast.Call)
                and getattr(n.func, "id", getattr(n.func, "attr", None)) == "require_maintenance_session"
                for n in ast.walk(tree))
    return out


def test_every_script_with_a_sql_write_asks_the_probe():
    writers = _sql_writers()
    # Calibration: the scan finds the scripts run above that hold their own SQL.
    assert {"backfill_locality_tag.py", "cluster_claims.py", "theme_cap_split.py",
            "refine_clusters.py", "run_assessment_worker.py"} <= set(writers), writers
    unguarded = {s for s, asks in writers.items() if not asks}
    assert unguarded == set(_EXEMPT), (
        "a script that writes must call maintenance_dsn.require_maintenance_session on its "
        "connection, or be listed in _EXEMPT with the reason")


def test_every_probing_script_is_run_above():
    probing = {s for s, asks in _sql_writers().items() if asks}
    # theme_cap_split's guard has its own tests (tests/theme/test_theme_cap_split.py).
    assert probing - {"theme_cap_split.py"} <= {w[0] for w in _WRITERS}

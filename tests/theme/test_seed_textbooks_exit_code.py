"""seed_themes_from_textbooks exits non-zero when it seeded nothing and failed.

It used to exit 0 with every section failed, and with --drop-auto-after it then
dropped the auto themes, which its module doc allows only after a successful
seed run. No database: the connection and the per-section worker are replaced.
"""
import types

import pytest

from scripts import seed_themes_from_textbooks as S


def _boom(section, args):
    raise RuntimeError("no such column")


def _status(status):
    row = {"sid": "s", "status": status, "error": "e", "reason": "r", "label": "l",
           "theme_id": "t", "n_assigned": 1}
    return lambda section, args: row if section["id"] == "a" or status != "ok" else {
        **row, "status": "err"}


@pytest.mark.parametrize("seed_one,sections,code", [
    (_boom, ["a", "b"], 1),
    (_status("err"), ["a", "b"], 1),
    (_status("ok"), ["a", "b"], 0),  # one seeded, one failed
    (_status("skip"), ["a"], 0),
    (_boom, [], 0),  # nothing to do
])
def test_exit_code(monkeypatch, seed_one, sections, code):
    dropped = []

    class Conn:
        def cursor(self):
            return types.SimpleNamespace(execute=lambda sql: None, fetchall=lambda: [])

        def commit(self):
            pass

        def close(self):
            pass

    monkeypatch.setattr(S.psycopg2, "connect", lambda url: Conn())
    monkeypatch.setattr(S, "require_maintenance_session", lambda conn: None)
    monkeypatch.setattr(S, "fetch_textbook_l1_claims",
                        lambda conn, limit: [{"id": s} for s in sections])
    monkeypatch.setattr(S, "seed_one", seed_one)
    monkeypatch.setattr(S, "drop_auto_themes", lambda conn: dropped.append(1) or 0)
    monkeypatch.setattr("sys.argv", ["seed", "--database-url", "postgres://u@localhost/x",
                                     "--drop-auto-after"])
    assert S.main() == code
    assert bool(dropped) is (code == 0), "auto themes are dropped only after a successful run"

"""backfill_intra_source_evidence_discount.py when its output file cannot be placed.

The file of affected claims is hard-linked into place before the UPDATE commits.
A file system without hard links must give the operator a message, not a
traceback, and must leave neither a discount nor a file behind. No database.

Run: python3 -m pytest -q scripts/tests/test_intra_source_discount_output.py
"""
import errno
import sys
from pathlib import Path
from unittest import mock

import pytest

pytest.importorskip("psycopg2")
REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))
import backfill_intra_source_evidence_discount as discount  # noqa: E402


@pytest.mark.parametrize("code, hint", [
    (errno.EPERM, True), (errno.EOPNOTSUPP, True), (errno.ENOSYS, True),
    (errno.ENOSPC, False),  # not about hard links: reported as what it is
])
def test_a_refused_hard_link_is_reported_and_nothing_is_kept(
    code, hint, tmp_path, monkeypatch, capsys
):
    out = tmp_path / "affected.txt"
    conn = mock.MagicMock()
    conn.cursor.return_value.__enter__.return_value.fetchall.return_value = [("a-claim",)]
    monkeypatch.setattr(discount.psycopg2, "connect", lambda *_a, **_k: conn)
    monkeypatch.setattr(discount, "require_maintenance_session", lambda _conn: None)
    monkeypatch.setattr(discount, "preview_distribution", lambda *_a: (1, {}))
    monkeypatch.setattr(discount.os, "link", mock.Mock(side_effect=OSError(code, "refused")))
    monkeypatch.setattr(sys, "argv", [
        discount.__file__, "--database-url", "postgres://unused/x", "--execute",
        "--affected-claims-out", str(out)])

    assert discount.main() == 1

    err = capsys.readouterr().err
    assert "nothing was changed" in err and str(out) in err
    assert ("hard links" in err) == hint, err
    conn.commit.assert_not_called()
    conn.rollback.assert_called_once()
    assert list(tmp_path.iterdir()) == []

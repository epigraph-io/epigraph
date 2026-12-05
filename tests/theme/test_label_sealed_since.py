"""label_themes_llm.py --relabel-sealed-since (backlog ab53f23d).

A privatization seal leaves claim_themes alone and records the ids of the
themes it took a member out of in an unattributed security_events row
(SEAL_THEMES_TOUCHED_EVENT, written by the seal in
epigraph_db::repos::privatization; the Rust side pins the event type and the
details key to this script's constants and tests that only the maintenance
role reads the row). This tests the script half:

  * a dry run lists exactly the themes recorded since the given time: not a
    theme recorded before it, not a theme no record names, not a recorded id
    that is no longer a theme, each once however many records name it, and
    it writes nothing;
  * a real run relabels exactly those themes, whatever their current label
    (a well-formed label is relabelled too: it may summarise sealed text), from
    their public members, and leaves every other theme's label alone;
  * the read refuses an application session (which row security narrows to
    no record) instead of returning an empty list a run would act on.
"""
import sys
import uuid

import pytest

from scripts import label_themes_llm as L
from tests.theme.conftest import make_embedding, script_dsn

PUBLIC_TEXT = "sealed-relabel public member about tidal-basalt"


def _theme(cur, label):
    cur.execute(
        "INSERT INTO claim_themes (label, description, claim_count, centroid) "
        "VALUES (%s, 'fixture description', 1, %s::vector) RETURNING id::text",
        (label, make_embedding(5)),
    )
    return cur.fetchone()[0]


def _member(cur, agent_id, theme_id):
    content = f"{PUBLIC_TEXT} {uuid.uuid4()}"
    cur.execute(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, embedding, theme_id) "
        "VALUES (%s, sha256(%s::bytea), 0.5, %s, %s::vector, %s) RETURNING id::text",
        (content, content, agent_id, make_embedding(5), theme_id),
    )
    return cur.fetchone()[0]


def _record(cur, theme_ids, at):
    """A seal's record, as the seal writes it (unattributed), at `at`."""
    cur.execute(
        "INSERT INTO security_events (event_type, agent_id, success, details, created_at) "
        "VALUES (%s, NULL, true, jsonb_build_object(%s::text, to_jsonb(%s::uuid[])), "
        "        %s::timestamptz)",
        (L.SEAL_THEMES_TOUCHED_EVENT, L.SEAL_TOUCHED_THEME_IDS_KEY, theme_ids, at),
    )


def _run(monkeypatch, capsys, *extra):
    """label_themes_llm.main against the test DB, the Claude CLI replaced by a
    recorder. Returns (the `sealed-theme` ids printed, the prompts sent)."""
    prompts = []

    def fake_cli(prompt, result_path, cwd, timeout=120):
        prompts.append(prompt)
        return {"label": "Relabelled after seal", "description": "From public members."}

    monkeypatch.setattr(L, "call_claude_cli", fake_cli)
    monkeypatch.delenv("MAINTENANCE_DATABASE_URL", raising=False)
    monkeypatch.setattr(
        sys, "argv", ["label_themes_llm.py", "--database-url", script_dsn(), *extra]
    )
    capsys.readouterr()
    assert L.main() == 0
    out = capsys.readouterr().out
    listed = [line.split()[1] for line in out.splitlines() if line.startswith("sealed-theme ")]
    return listed, prompts


def _labels(db, ids):
    db.rollback()
    with db.cursor() as cur:
        cur.execute(
            "SELECT id::text, label FROM claim_themes WHERE id::text = ANY(%s)", (list(ids),)
        )
        return dict(cur.fetchall())


def test_relabel_sealed_since_takes_exactly_the_recorded_themes(
    db, seed_agent, monkeypatch, capsys
):
    with db.cursor() as cur:
        touched_a = _theme(cur, "Tidal basalt weathering")  # a real label, not a placeholder
        touched_b = _theme(cur, "auto-7")
        earlier = _theme(cur, "Recorded before the cutoff")
        unrecorded = _theme(cur, "Never sealed")
        members = [_member(cur, seed_agent, t) for t in (touched_a, touched_b, earlier, unrecorded)]
        gone = str(uuid.uuid4())  # recorded, then the theme was deleted
        _record(cur, [earlier], "2026-11-01T00:00:00Z")
        _record(cur, [touched_a, gone], "2026-12-02T00:00:00Z")
        _record(cur, [touched_b, touched_a], "2026-12-03T00:00:00Z")
    db.commit()
    themes = [touched_a, touched_b, earlier, unrecorded]
    try:
        before = _labels(db, themes)
        listed, prompts = _run(
            monkeypatch, capsys, "--relabel-sealed-since", "2026-12-01T00:00:00Z", "--dry-run"
        )
        assert listed == [touched_a, touched_b], (
            "the dry run lists the themes recorded since the cutoff, oldest record first, "
            f"each once, and only those still in claim_themes: {listed}"
        )
        assert prompts == []
        assert _labels(db, themes) == before, "a dry run writes nothing"

        # CONTROL: an earlier cutoff takes the earlier record too, so the
        # exclusion above is the cutoff's doing.
        listed, _ = _run(
            monkeypatch, capsys, "--relabel-sealed-since", "2026-10-01T00:00:00Z", "--dry-run"
        )
        assert listed == [earlier, touched_a, touched_b], listed

        listed, prompts = _run(monkeypatch, capsys, "--relabel-sealed-since", "2026-12-01T00:00:00Z")
        assert listed == [touched_a, touched_b]
        assert len(prompts) == 2 and all(PUBLIC_TEXT in p for p in prompts), prompts
        after = _labels(db, themes)
        assert after[touched_a] == "Relabelled after seal", "a real label is relabelled too"
        assert after[touched_b] == "Relabelled after seal"
        assert after[earlier] == before[earlier]
        assert after[unrecorded] == before[unrecorded]
    finally:
        db.rollback()
        with db.cursor() as cur:
            cur.execute("UPDATE claims SET theme_id = NULL WHERE id::text = ANY(%s)", (members,))
            cur.execute("DELETE FROM claims WHERE id::text = ANY(%s)", (members,))
            cur.execute("DELETE FROM claim_themes WHERE id::text = ANY(%s)", (themes,))
        db.commit()


def test_relabel_sealed_since_refuses_a_session_that_cannot_read_the_records(db):
    """An `epigraph_app` session reads none of the seal's records (row
    security), so the old read returned [] and the run relabelled nothing with
    exit 0. It must refuse instead. Calibrated: the fixture session reads the
    same record, so the refusal is the session check's doing, not an empty
    table."""
    with db.cursor() as cur:
        theme = _theme(cur, "Recorded theme")
        _record(cur, [theme], "2026-12-02T00:00:00Z")
    db.commit()
    try:
        assert L.sealed_theme_ids_since(db, "2026-12-01T00:00:00Z") == [theme], (
            "calibration: the fixture session reads the record"
        )
        db.rollback()
        with db.cursor() as cur:
            cur.execute("SET SESSION AUTHORIZATION epigraph_app")
        with pytest.raises(L.NotMaintenanceSession):
            L.sealed_theme_ids_since(db, "2026-12-01T00:00:00Z")
    finally:
        db.rollback()  # also undoes SET SESSION AUTHORIZATION
        with db.cursor() as cur:
            cur.execute("DELETE FROM claim_themes WHERE id = %s", (theme,))
        db.commit()

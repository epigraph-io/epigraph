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
  * a complete run prints the next run's cutoff, and a seal in flight while it
    read is selected from that cutoff; an incomplete run prints none;
  * the read refuses an application session (which row security narrows to
    no record) instead of returning an empty list a run would act on.
"""
import sys
import threading
import uuid

import psycopg2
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
    listed, prompts, _, _ = _run_with_cutoff(monkeypatch, capsys, *extra)
    return listed, prompts


def _run_with_cutoff(monkeypatch, capsys, *extra, answers=True):
    """As _run, plus the `next-cutoff` timestamps printed, and stderr. With
    answers=False the CLI gives no valid answer, so every theme fails."""
    prompts = []

    def fake_cli(prompt, result_path, cwd, timeout=120):
        prompts.append(prompt)
        if not answers:
            return None
        return {"label": "Relabelled after seal", "description": "From public members."}

    monkeypatch.setattr(L, "call_claude_cli", fake_cli)
    monkeypatch.delenv("MAINTENANCE_DATABASE_URL", raising=False)
    monkeypatch.setattr(
        sys, "argv", ["label_themes_llm.py", "--database-url", script_dsn(), *extra]
    )
    capsys.readouterr()
    status = L.main()
    out, err = capsys.readouterr()
    listed = [line.split()[1] for line in out.splitlines() if line.startswith("sealed-theme ")]
    cutoffs = [
        line.split(" ", 1)[1] for line in out.splitlines() if line.startswith("next-cutoff ")
    ]
    assert status == (L.EXIT_SOME_FAILED if prompts and not answers else 0)
    return listed, prompts, cutoffs, err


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


def test_only_a_complete_run_prints_the_next_cutoff(db, seed_agent, monkeypatch, capsys):
    """A cutoff handed on after a dry run, a --limit cut or a failure would
    skip the themes that run left with their old label for good."""
    since = ("--relabel-sealed-since", "2026-12-01T00:00:00Z")
    with db.cursor() as cur:
        themes = [_theme(cur, "First recorded"), _theme(cur, "Second recorded")]
        members = [_member(cur, seed_agent, t) for t in themes]
        _record(cur, themes, "2026-12-02T00:00:00Z")
    db.commit()
    try:
        assert _run_with_cutoff(monkeypatch, capsys, *since, "--dry-run")[2] == []
        listed, prompts, cutoffs, err = _run_with_cutoff(
            monkeypatch, capsys, *since, "--limit", "1"
        )
        assert (len(listed), len(prompts), cutoffs) == (2, 1, [])
        advice = "without --limit or with --limit 2 or more"
        assert advice in err, "the same --limit would pick the same first theme for ever"
        _, prompts, cutoffs, err = _run_with_cutoff(monkeypatch, capsys, *since, answers=False)
        assert (len(prompts), cutoffs) == (2, [])
        assert "Not every sealed theme was relabelled" in err and advice not in err
        _, prompts, cutoffs, _ = _run_with_cutoff(monkeypatch, capsys, *since, "--limit", "2")
        assert (len(prompts), len(cutoffs)) == (2, 1), "a limit that cut nothing is complete"
        assert len(cutoffs[0].split()) == 1, f"one shell word: {cutoffs}"
    finally:
        db.rollback()
        with db.cursor() as cur:
            cur.execute("DELETE FROM claims WHERE id::text = ANY(%s)", (members,))
            cur.execute("DELETE FROM claim_themes WHERE id::text = ANY(%s)", (themes,))
        db.commit()


@pytest.mark.parametrize("isolation", ["read committed", "repeatable read", "serializable"])
def test_a_seal_in_flight_is_selected_by_this_read_or_from_its_cutoff(db, isolation):
    """Two seals whose transactions both began before the read. One already
    holds the privatization lock: the read waits for it and returns its theme.
    The other takes the lock afterwards: the read misses it, and the cutoff the
    read returned selects it. The lock is free once the read returns, so the
    relabelling that follows blocks no seal. That holds whatever isolation level
    the reader's login defaults to: above READ COMMITTED the read's snapshot
    would predate the lock, and the first seal would be lost to both reads.

    Each stand-in seal writes its record as the Rust seal does, stamped with
    the time of the INSERT, under the lock (seal_side_channels.rs pins that
    side)."""
    lock = "SELECT pg_advisory_xact_lock(hashtext(%s))"
    record = (
        "INSERT INTO security_events (event_type, agent_id, success, details, created_at) "
        "VALUES (%s, NULL, true, jsonb_build_object(%s::text, to_jsonb(%s::uuid[])), "
        "        GREATEST(now(), clock_timestamp()))"
    )
    with db.cursor() as cur:
        first, second = _theme(cur, "Sealed first"), _theme(cur, "Sealed second")
        cur.execute("SELECT clock_timestamp()::text")
        since = cur.fetchone()[0]
    db.commit()
    seal_a, seal_b, reader = (psycopg2.connect(script_dsn()) for _ in range(3))
    with reader.cursor() as cur:
        cur.execute("SELECT set_config('default_transaction_isolation', %s, false)", (isolation,))
    reader.commit()
    with reader.cursor() as cur:
        cur.execute("SHOW transaction_isolation")
        assert cur.fetchone()[0] == isolation, "calibration: the reader's default took"
    reader.commit()
    result = []
    thread = threading.Thread(
        target=lambda: result.append(L.sealed_theme_ids_since(reader, since)), daemon=True
    )
    try:
        with seal_a.cursor() as a, seal_b.cursor() as b:
            b.execute("SELECT now()")  # B's transaction starts here
            a.execute(lock, (L.PRIVATIZATION_LOCK_KEY,))
            a.execute(
                record, (L.SEAL_THEMES_TOUCHED_EVENT, L.SEAL_TOUCHED_THEME_IDS_KEY, [first])
            )
            thread.start()
            thread.join(1.0)
            assert thread.is_alive(), "the read waits for the seal that holds the lock"
            seal_a.commit()
            thread.join(30)
            assert result and result[0][0] == [first], result
            cutoff = result[0][1]

            b.execute("SELECT pg_try_advisory_xact_lock(hashtext(%s))", (L.PRIVATIZATION_LOCK_KEY,))
            assert b.fetchone()[0], "the read released the lock before returning"
            b.execute(
                record, (L.SEAL_THEMES_TOUCHED_EVENT, L.SEAL_TOUCHED_THEME_IDS_KEY, [second])
            )
            seal_b.commit()
        assert L.sealed_theme_ids_since(reader, cutoff)[0] == [second], (
            "the cutoff takes the seal the read missed, and not the one it returned"
        )
    finally:
        for conn in (seal_a, seal_b):
            conn.close()
        thread.join(30)
        reader.close()
        db.rollback()
        with db.cursor() as cur:
            cur.execute("DELETE FROM claim_themes WHERE id::text = ANY(%s)", ([first, second],))
        db.commit()


def test_the_read_gives_the_lock_up_when_a_table_is_locked(db):
    """While the read holds the privatization lock every seal waits for it, and
    gives up after 3 s. So the read must not itself queue behind a table lock
    for the time it allows a seal: it fails within a second or so, and the
    privatization lock is free again."""
    sealer, reader = (psycopg2.connect(script_dsn()) for _ in range(2))
    raised = []

    def read():
        try:
            L.sealed_theme_ids_since(reader, "2026-12-01T00:00:00Z")
        except psycopg2.Error as e:
            raised.append(e)

    thread = threading.Thread(target=read, daemon=True)
    try:
        with db.cursor() as cur:
            cur.execute("LOCK TABLE claim_themes IN ACCESS EXCLUSIVE MODE")
        thread.start()
        thread.join(2.5)
        assert not thread.is_alive(), "the read still holds the lock while it waits for the table"
        assert [type(e) for e in raised] == [psycopg2.errors.LockNotAvailable], raised
        with sealer.cursor() as cur:
            cur.execute(
                "SELECT pg_try_advisory_xact_lock(hashtext(%s))", (L.PRIVATIZATION_LOCK_KEY,)
            )
            assert cur.fetchone()[0], "a seal can take the lock"
    finally:
        db.rollback()
        thread.join(30)
        sealer.close()
        reader.close()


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
        assert L.sealed_theme_ids_since(db, "2026-12-01T00:00:00Z")[0] == [theme], (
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

"""The theme-cap split's CLI and DB arm (Atlas W1, backlog 8c4aefda).

Runs scripts/theme_cap_split.py's plan / export / compute / apply / reverse
against the tests/theme fixture database (a fresh database migrated to head;
CI's `python` job provisions it and sets EPIGRAPH_PYTEST_REQUIRE_DB=1).

The cap is scaled down to 40 so a fixture of a few dozen claims exercises the
same paths a 2,000 cap does on a real corpus. Each seeded group sits on its own
dominant embedding axis (conftest.make_embedding), so the split can only
recover the groups as seeded.
"""
import contextlib
import io
import json
import os
import pathlib
import subprocess
import sys
import urllib.parse
import uuid

import psycopg2
import pytest

from scripts import label_themes_llm as L
from scripts import theme_cap_core as core
from scripts import theme_cap_split as S
from tests.theme.conftest import TEST_DSN, make_embedding, script_dsn
from tests import db_roles
from tests.theme.test_theme_cap_core import _blobs

REPO = pathlib.Path(__file__).resolve().parents[2]

CAP = 40
RUN_ID = "33333333-3333-3333-3333-333333333333"
PARENT_LABEL = "Parent Theme Name"
TEXT_MARK = "capsplit-member-text-"
A1, A2, A3, A4 = (f"0000000{i}-0000-4000-8000-000000000000" for i in range(1, 5))
T1, T2 = "11111111-0000-4000-8000-000000000000", "22222222-0000-4000-8000-000000000000"


def _claim(cur, agent_id, theme_id, seed, embedded=True, owner=None, current=True):
    content = f"{TEXT_MARK}{uuid.uuid4()}"
    emb = make_embedding(seed) if embedded and current else None
    if owner is None:
        cur.execute(
            "INSERT INTO claims (content, content_hash, truth_value, agent_id, embedding, theme_id, "
            "                    is_current) "
            "VALUES (%s, sha256(%s::bytea), 0.5, %s, %s::vector, %s, %s) RETURNING id::text",
            (content, content, agent_id, emb, theme_id, current),
        )
    else:
        cur.execute(
            "INSERT INTO claims (content, content_hash, truth_value, agent_id, embedding, "
            "                    theme_id, visibility, owner_group_id) "
            "VALUES (%s, sha256(%s::bytea), 0.5, %s, %s::vector, %s, 'group', %s) "
            "RETURNING id::text",
            (content, content, agent_id, emb, theme_id, owner),
        )
    return cur.fetchone()[0]


def _theme(db, agent_id, sizes, label=PARENT_LABEL, props=None, unembedded=0, seed0=1,
           with_3072=True, retired=0):
    """A theme whose members form len(sizes) separated groups, plus `unembedded`
    current members with no embedding and `retired` non-current members (which
    carry none, as chk_deprecated_no_embedding requires).
    Returns (theme_id, [ids of group 0, ...], [unembedded and retired ids])."""
    props = props if props is not None else {"source": "cluster_run",
                                             "cluster_run_id": RUN_ID, "cluster_id": 7}
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO claim_themes (label, description, claim_count, centroid, centroid_3072, "
            "                          properties) "
            "VALUES (%s, 'whole-theme description', %s, %s::vector, %s::vector, %s::jsonb) "
            "RETURNING id::text",
            (label, sum(sizes), make_embedding(seed0),
             make_embedding(seed0, dim=3072) if with_3072 else None, json.dumps(props)),
        )
        theme_id = cur.fetchone()[0]
        groups = [[_claim(cur, agent_id, theme_id, seed0 + g) for _ in range(n)]
                  for g, n in enumerate(sizes)]
        loose = [_claim(cur, agent_id, theme_id, seed0, embedded=False)
                 for _ in range(unembedded)]
        loose += [_claim(cur, agent_id, theme_id, seed0, current=False) for _ in range(retired)]
    db.commit()
    return theme_id, groups, loose


def _snapshot(db):
    """Every claim_themes row in full, and the claims membership projection."""
    with db.cursor() as cur:
        cur.execute("SELECT ct::text FROM claim_themes ct ORDER BY id")
        themes = [r[0] for r in cur.fetchall()]
        cur.execute("SELECT md5(coalesce(string_agg(id::text || ':' || "
                    "coalesce(theme_id::text, '-'), '|' ORDER BY id), '')) FROM claims")
        members = cur.fetchone()[0]
    db.rollback()
    return themes, members


def _sizes(db):
    with db.cursor() as cur:
        cur.execute("SELECT theme_id::text, count(*) FROM claims WHERE theme_id IS NOT NULL "
                    "GROUP BY theme_id")
        out = dict(cur.fetchall())
    db.rollback()
    return out


def _theme_of(db, ids):
    with db.cursor() as cur:
        cur.execute("SELECT DISTINCT theme_id::text FROM claims WHERE id = ANY(%s::uuid[])", (ids,))
        out = sorted(r[0] for r in cur.fetchall())
    db.rollback()
    return out


def _run(argv):
    """main(argv) with stdout/stderr captured; returns (stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        assert S.main(argv) == 0
    return out.getvalue(), err.getvalue()


def test_plan_lists_every_over_cap_theme_with_part_sizes(db, seed_agent, tmp_path):
    big, _, _ = _theme(db, seed_agent, (30, 25, 20))
    pair, _, _ = _theme(db, seed_agent, (25, 25), label="Second Theme", seed0=10)
    small, _, _ = _theme(db, seed_agent, (12,), label="Small Theme", seed0=20)
    before = _snapshot(db)

    out, _ = _run(["plan", "--database-url", script_dsn(), "--cap", str(CAP),
                   "--out", str(tmp_path / "plan.json")])

    report = {r["theme_id"]: r for r in json.loads(out)["themes"]}
    assert set(report) == {big, pair}, "plan must list every theme over the cap, and only those"
    assert report[big]["part_sizes"] == [30, 25, 20]
    assert report[pair]["part_sizes"] == [25, 25]
    assert all(r["reaches_cap"] for r in report.values())
    assert small not in report
    assert _snapshot(db) == before, "plan is a dry run and must write nothing"
    result = json.loads((tmp_path / "plan.json").read_text())
    assert {t["theme_id"] for t in result["themes"]} == {big, pair}


def test_apply_leaves_no_theme_over_cap_and_largest_keeps_id(db, script_db, seed_agent, tmp_path):
    theme, (g0, g1, g2), _ = _theme(db, seed_agent, (30, 25, 20))

    result, _ = S.plan(script_db, cap=CAP)
    manifest = S.apply_result(script_db, result, tmp_path / "m.json")

    sizes = _sizes(db)
    assert max(sizes.values()) <= CAP
    assert _theme_of(db, g0) == [theme], "the largest part keeps the theme id"
    (t1,), (t2,) = _theme_of(db, g1), _theme_of(db, g2)
    assert len({theme, t1, t2}) == 3
    assert [p["theme_id"] for p in manifest["themes"][0]["new_parts"]] == [t1, t2]
    with db.cursor() as cur:
        cur.execute("SELECT id::text, label, description, claim_count, centroid IS NULL, "
                    "centroid_3072 IS NULL, properties FROM claim_themes ORDER BY claim_count DESC")
        rows = cur.fetchall()
    db.rollback()
    assert [(r[0], r[3]) for r in rows] == [(theme, 30), (t1, 25), (t2, 20)]
    for part, (_, label, desc, _, centroid_null, c3072_null, props) in enumerate(rows):
        assert label == f"{PARENT_LABEL} · part {part + 1}"
        assert not L.is_placeholder_label(label)
        assert desc == ""
        assert not centroid_null
        # no member has a 3072 embedding, so the recomputed 3072 centroid is NULL
        # rather than the parent's stale whole-theme one
        assert c3072_null
        assert props["needs_naming"] is True
        assert (props["split_of"], props["split_part"], props["split_path"]) == (theme, part, [part])
        assert (props["cluster_run_id"], props["cluster_id"]) == (RUN_ID, 7)
        assert props["split_run"] == manifest["split_run"]
        assert props["split_id_chunk_cuts"] == 0


def test_resplit_keeps_earlier_lineage_and_a_unique_path(db, script_db, seed_agent, tmp_path):
    earlier = str(uuid.uuid4())
    theme, _, _ = _theme(db, seed_agent, (30, 25), label="Older Part · part 2", props={
        "cluster_run_id": RUN_ID, "cluster_id": 7, "split_of": earlier, "split_part": 1})

    result, _ = S.plan(script_db, cap=CAP)
    S.apply_result(script_db, result, tmp_path / "m.json")

    with db.cursor() as cur:
        cur.execute("SELECT label, properties FROM claim_themes ORDER BY claim_count DESC")
        rows = cur.fetchall()
    db.rollback()
    assert [p["split_path"] for _, p in rows] == [[1, 0], [1, 1]]
    assert [label for label, _ in rows] == ["Older Part · part 2.1", "Older Part · part 2.2"]
    for _, p in rows:
        assert p["split_of"] == theme
        assert p["split_history"] == [{"split_of": earlier, "split_part": 1}]


def test_apply_then_reverse_is_byte_identical(db, seed_agent, tmp_path):
    _theme(db, seed_agent, (30, 25, 20))
    _theme(db, seed_agent, (25, 25), label="Second Theme", seed0=10, with_3072=False)
    before = _snapshot(db)
    export, result, manifest = tmp_path / "export", tmp_path / "r.json", tmp_path / "m.json"

    old_umask = os.umask(0o022)  # a typical umask: the export must not rely on a strict one
    try:
        _run(["export", "--database-url", script_dsn(), "--cap", str(CAP), "--out", str(export)])
    finally:
        os.umask(old_umask)
    npz = sorted(export.glob("*.npz"))
    assert len(npz) == 2
    # embeddings approximate claim content: everything the export creates is owner-only
    for f in [export, export / "export.json", *npz]:
        assert f.stat().st_mode & 0o077 == 0, (f.name, oct(f.stat().st_mode))
    _run(["compute", "--from", str(export), "--out", str(result)])
    # no plan was reviewed here: a compute result needs the explicit opt-out
    out, _ = _run(["apply", "--database-url", script_dsn(), "--from", str(result),
                   "--unreviewed", "--manifest", str(manifest)])
    assert json.loads(out)["review"] == "unreviewed"
    assert json.loads(manifest.read_text())["review"] == "unreviewed"
    assert _snapshot(db) != before
    assert max(_sizes(db).values()) <= CAP
    _run(["reverse", "--database-url", script_dsn(), "--manifest", str(manifest)])

    assert _snapshot(db) == before, "reverse must restore claim_themes and membership exactly"


def _theme_ids(db):
    with db.cursor() as cur:
        cur.execute("SELECT id::text FROM claim_themes")
        out = {r[0] for r in cur.fetchall()}
    db.rollback()
    return out


def test_apply_and_reverse_name_every_theme_whose_derived_rows_are_stale(db, seed_agent,
                                                                         tmp_path):
    """Backlog 30633061: after an apply (and after its reverse) the graph
    neighbourhoods and Atlas layout rows of every split parent and every new
    part are stale. Both commands name exactly those themes, the manifest
    records them, and the output carries the rebuild steps: a new ClusterGraph
    run (enqueued, then drained), then a new layout run."""
    big, _, _ = _theme(db, seed_agent, (30, 25, 20))
    pair, _, _ = _theme(db, seed_agent, (25, 25), label="Second Theme", seed0=10)
    small, _, _ = _theme(db, seed_agent, (12,), label="Small Theme", seed0=20)
    themes_before = _theme_ids(db)
    plan, manifest = tmp_path / "plan.json", tmp_path / "m.json"
    _run(["plan", "--database-url", script_dsn(), "--cap", str(CAP), "--out", str(plan)])

    out, _ = _run(["apply", "--database-url", script_dsn(), "--from", str(plan),
                   "--manifest", str(manifest)])

    new_parts = _theme_ids(db) - themes_before
    assert len(new_parts) == 3, "CALIBRATION: the fixture splits into three new parts"
    stale = sorted({big, pair} | new_parts)
    applied = json.loads(out)
    assert applied["touched_theme_ids"] == stale
    assert small not in applied["touched_theme_ids"]
    assert json.loads(manifest.read_text())["touched_theme_ids"] == stale
    assert json.loads(manifest.read_text())["rebuild_next"] == S.REBUILD_STEPS
    assert applied["rebuild_next"] == S.REBUILD_STEPS
    steps = [step.split()[0] for step in S.REBUILD_STEPS]
    assert steps.index("enqueue_job") < steps.index("drain_jobs") < steps.index("atlas_layout")
    assert '"ClusterGraph"' in S.REBUILD_STEPS[steps.index("enqueue_job")]

    out, _ = _run(["reverse", "--database-url", script_dsn(), "--manifest", str(manifest)])

    reversed_ = json.loads(out)
    assert _theme_ids(db) == themes_before, "CALIBRATION: the reverse deleted the parts"
    assert reversed_["touched_theme_ids"] == stale
    assert reversed_["rebuild_next"] == S.REBUILD_STEPS

    # A second reverse of the same manifest changes nothing, so it must not
    # ask for a whole-graph re-cluster.
    out, _ = _run(["reverse", "--database-url", script_dsn(), "--manifest", str(manifest)])

    again = json.loads(out)
    assert {t["status"] for t in again["themes"]} == {"nothing to reverse"}, \
        "CALIBRATION: the second reverse is a no-op"
    assert again["rebuild_next"] == []


def _intake_group(cur, agent_id):
    gid = str(uuid.uuid4())
    cur.execute(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind, created_by_agent_id) "
        "VALUES (%s, 'intake', 'did:test:team:' || %s, sha256(%s::bytea), 'team', %s)",
        (gid, gid, gid, agent_id),
    )
    cur.execute("INSERT INTO bug_report_intake_settings (intake_group_id) VALUES (%s)", (gid,))
    return gid


def test_no_claim_text_reaches_any_output(db, seed_agent, tmp_path):
    theme, groups, _ = _theme(db, seed_agent, (30, 25, 20))
    with db.cursor() as cur:
        group = _intake_group(cur, seed_agent)
        report_claim = _claim(cur, seed_agent, theme, 3, owner=group)  # sits with group 2
    db.commit()
    try:
        export, result, manifest = tmp_path / "e", tmp_path / "r.json", tmp_path / "m.json"
        outputs = [
            _run(["plan", "--database-url", script_dsn(), "--cap", str(CAP),
                  "--out", str(tmp_path / "p.json")]),
            _run(["export", "--database-url", script_dsn(), "--cap", str(CAP), "--out", str(export)]),
            _run(["compute", "--from", str(export), "--out", str(result)]),
            # the on-box plan is the reviewed plan; the same host's compute matches it
            _run(["apply", "--database-url", script_dsn(), "--from", str(result),
                  "--reviewed-plan", str(tmp_path / "p.json"), "--manifest", str(manifest)]),
        ]
        applied = json.loads(outputs[-1][0])
        assert applied["checked_against_review"] and applied["review"] == "reviewed-plan"
        blobs = [s.encode() for pair in outputs for s in pair]
        blobs += [f.read_bytes() for f in tmp_path.rglob("*") if f.is_file()]
        with db.cursor() as cur:
            cur.execute("SELECT string_agg(label || description || properties::text, '|') "
                        "FROM claim_themes")
            blobs.append(cur.fetchone()[0].encode())
        db.rollback()
        assert not [b for b in blobs if TEXT_MARK.encode() in b], "claim text leaked"
        # The intake rule covers labels only; an intake member moves with its part.
        assert _theme_of(db, [report_claim]) == _theme_of(db, groups[2])
    finally:
        db.rollback()
        with db.cursor() as cur:
            cur.execute("DELETE FROM bug_report_intake_settings")
            cur.execute("UPDATE claims SET theme_id = NULL WHERE id = %s", (report_claim,))
            cur.execute("DELETE FROM claims WHERE id = %s", (report_claim,))
            cur.execute("SET LOCAL epigraph.allow_group_delete = 'yes'")
            cur.execute("DELETE FROM groups WHERE id = %s", (group,))
        db.commit()


def test_apply_refuses_a_stale_result_and_writes_nothing(db, script_db, seed_agent, tmp_path):
    theme, _, _ = _theme(db, seed_agent, (30, 25, 20))
    result, _ = S.plan(script_db, cap=CAP)
    with db.cursor() as cur:
        _claim(cur, seed_agent, theme, 1)  # assigned after the plan
    db.commit()
    before = _snapshot(db)

    with pytest.raises(ValueError, match="no longer matches"):
        S.apply_result(script_db, result, tmp_path / "m.json")

    assert _snapshot(db) == before
    assert not (tmp_path / "m.json").exists()


def _current_sizes(db):
    with db.cursor() as cur:
        cur.execute("SELECT theme_id::text, count(*) FROM claims WHERE theme_id IS NOT NULL "
                    "AND COALESCE(is_current, true) GROUP BY theme_id")
        out = dict(cur.fetchall())
    db.rollback()
    return out


def test_apply_places_unembedded_members_under_the_cap(db, script_db, seed_agent, tmp_path):
    """Current members without an embedding no longer stay in the kept part
    whatever its size (029392cb): apply fills the parts up to the cap in part
    order, and the theme ends under the cap with every member placed. Reverse
    still restores everything."""
    theme, groups, loose = _theme(db, seed_agent, (30, 25, 20), unembedded=15)
    result, report = S.plan(script_db, cap=CAP)
    assert report[0]["reaches_cap"] is True
    # kept part 30 + 10, part 2 25 + 5 (claim-id order), part 3 untouched
    assert report[0]["part_sizes_with_unembedded"] == [40, 30, 20]
    before = _snapshot(db)

    manifest = S.apply_result(script_db, result, tmp_path / "m.json")

    sizes = _current_sizes(db)
    assert sorted(sizes.values(), reverse=True) == [40, 30, 20] and max(sizes.values()) <= CAP
    assert _theme_of(db, groups[0]) == [theme]
    placed = sorted(loose)
    assert _theme_of(db, placed[:10]) == [theme], "the kept part fills first, in id order"
    moved = manifest["themes"][0]["new_parts"][0]
    assert set(placed[10:]) <= set(moved["claim_ids"]), "the rest is recorded for reverse"
    _run(["reverse", "--database-url", script_dsn(), "--manifest", str(tmp_path / "m.json")])
    assert _snapshot(db) == before


@pytest.mark.parametrize("embedded, unembedded, final", [
    ((35,), 10, [40, 5]),  # embedded members fit in ONE part; the theme is still over the cap
    ((), 45, [40, 5]),     # no embedded member at all: the result has no parts for it
], ids=["one-part", "no-embeddings"])
def test_apply_splits_an_over_cap_theme_the_embeddings_cannot(db, script_db, seed_agent, tmp_path,
                                                              embedded, unembedded, final):
    """A theme the embedding split leaves whole used to refuse the WHOLE apply
    (the W1 apply could not place its unembedded members). Now apply places
    them into parts under the cap, the splittable theme in the same result is
    split as before, and reverse restores both."""
    stuck, _, loose = _theme(db, seed_agent, embedded, label="Unembedded Theme", seed0=40,
                             unembedded=unembedded)
    _theme(db, seed_agent, (30, 25, 20))  # a splittable theme in the same result
    result, report = S.plan(script_db, cap=CAP)
    by_id = {r["theme_id"]: r for r in report}
    assert by_id[stuck]["current"] == 45 and by_id[stuck]["reaches_cap"] is True
    assert by_id[stuck]["part_sizes_with_unembedded"] == final
    before = _snapshot(db)

    S.apply_result(script_db, result, tmp_path / "m.json")

    sizes = _current_sizes(db)
    assert max(sizes.values()) <= CAP
    assert len(sizes) == 2 + 3, "both themes split: 2 parts and 3 parts"
    assert sizes[stuck] == final[0], "the kept part keeps the theme id"
    assert sum(sizes[t] for t in _theme_of(db, loose)) == 45, "every member is in some part"
    _run(["reverse", "--database-url", script_dsn(), "--manifest", str(tmp_path / "m.json")])
    assert _snapshot(db) == before


@pytest.mark.parametrize("sizes, n, taken, extra", [
    ([30, 25, 20], 15, [10, 5, 0], []),
    ([35], 10, [5], [5]),
    ([], 45, [], [40, 5]),
    ([], 80, [], [40, 40]),
    ([40, 40], 3, [0, 0], [3]),
    ([12], 0, [0], []),
])
def test_unembedded_slots_fill_parts_in_order_then_chunk(sizes, n, taken, extra):
    assert core.unembedded_slots(sizes, n, CAP) == (taken, extra)


def test_place_unembedded_is_input_order_free_and_covers_every_member():
    parts = [[A3, A1], [A2]]
    loose = [f"9{i:07d}-0000-4000-8000-000000000000" for i in range(5)]
    a = core.place_unembedded(parts, loose, 3)
    b = core.place_unembedded(parts, list(reversed(loose)), 3)
    assert a == b
    assert a == [[A1, A3, loose[0]], [A2, loose[1], loose[2]], [loose[3], loose[4]]]
    assert sorted(c for p in a for c in p) == sorted([A1, A2, A3, *loose])


def test_plan_and_parts_record_an_id_order_cut(db, script_db, seed_agent, tmp_path):
    """Members with identical vectors can only be cut by claim id. The dry run
    and the written parts both say so, so it is countable on a real corpus."""
    theme, _, _ = _theme(db, seed_agent, (45,))  # one seeded group: identical embeddings

    result, report = S.plan(script_db, cap=CAP)
    assert report[0]["id_chunk_cuts"] >= 1 and report[0]["part_sizes"] == [23, 22]
    S.apply_result(script_db, result, tmp_path / "m.json")

    with db.cursor() as cur:
        cur.execute("SELECT properties FROM claim_themes")
        props = [r[0] for r in cur.fetchall()]
    db.rollback()
    assert len(props) == 2
    assert all(p["split_id_chunk_cuts"] == report[0]["id_chunk_cuts"] for p in props)


class _NoDB:
    def __getattr__(self, name):
        raise AssertionError(f"apply touched the database ({name}) before checking the cap")


def test_apply_refuses_a_result_whose_cap_is_over_its_own():
    """The result file may come back from off the box; its cap must not be what
    decides how large a part may be."""
    result = {"format": core.RESULT_FORMAT, "cap": 8000, "seed": 42, "themes": []}

    with pytest.raises(ValueError, match="over apply's cap of 2000"):
        S.apply_result(_NoDB(), result, "unused.json")


def _result(themes, cap=CAP, seed=42):
    return {"format": core.RESULT_FORMAT, "cap": cap, "seed": seed,
            "themes": [{"theme_id": t, "parts": parts, "id_chunk_cuts": 0}
                       for t, parts in themes]}


def test_parts_digest_is_the_parts_and_nothing_else():
    """The digest a reviewed plan is compared by: theme order, member order and
    bookkeeping fields do not move it; a moved member, a swapped kept part, the
    cap or the seed do."""
    base = core.parts_digest(_result([(T1, [[A1, A2], [A3]]), (T2, [[A4]])]))
    same = _result([(T2, [[A4]]), (T1, [[A2, A1], [A3]])])
    same["themes"][0]["id_chunk_cuts"] = 3
    same["parts_digest"] = "0" * 64  # a stored digest is never read
    same["source"] = "compute"  # a plan and a matching compute result share a digest
    assert core.parts_digest(same) == base
    for other in (
        _result([(T1, [[A1], [A2, A3]]), (T2, [[A4]])]),   # one member moved
        _result([(T1, [[A3], [A1, A2]]), (T2, [[A4]])]),   # the kept part swapped
        _result([(T1, [[A1, A2], [A3]]), (T2, [[A4]])], cap=CAP + 1),
        _result([(T1, [[A1, A2], [A3]]), (T2, [[A4]])], seed=7),
        _result([(T1, [[A1, A2], [A3]])]),                 # a theme dropped
    ):
        assert core.parts_digest(other) != base


def test_apply_refuses_a_result_that_is_not_the_reviewed_plan():
    """An off-box compute whose parts differ from the on-box plan the operator
    reviewed is refused before the database is touched (c7c6e7ce)."""
    reviewed = _result([(T1, [[A1, A2], [A3]])])
    off_box = _result([(T1, [[A1], [A2, A3]])])

    with pytest.raises(ValueError, match="not the reviewed plan's"):
        S.apply_result(_NoDB(), off_box, "unused.json",
                       expect_digest=core.parts_digest(reviewed))


def test_apply_cli_refuses_an_unreviewed_result_before_connecting(tmp_path, monkeypatch):
    """`apply --reviewed-plan` (and `--expect-digest`) refuse a differing result
    before any connection is made, and let the reviewed one through to connect."""
    plan_file, result_file = tmp_path / "plan.json", tmp_path / "result.json"
    plan_file.write_text(json.dumps(_result([(T1, [[A1, A2], [A3]])])))
    result_file.write_text(json.dumps(_result([(T1, [[A1], [A2, A3]])])))

    def no_connect(*_a, **_k):
        raise AssertionError("connected before checking the reviewed plan")

    monkeypatch.setattr(S, "connect", no_connect)
    for flag in (["--reviewed-plan", str(plan_file)],
                 ["--expect-digest", core.parts_digest(json.loads(plan_file.read_text()))]):
        with pytest.raises(ValueError, match="not the reviewed plan's"):
            S.main(["apply", "--from", str(result_file), *flag,
                    "--manifest", str(tmp_path / "m.json")])
    assert not (tmp_path / "m.json").exists()

    class Connected(Exception):
        pass

    def connect(*_a, **_k):
        raise Connected

    monkeypatch.setattr(S, "connect", connect)
    with pytest.raises(Connected):
        S.main(["apply", "--from", str(plan_file), "--reviewed-plan", str(plan_file),
                "--manifest", str(tmp_path / "m.json")])


def test_apply_cli_refuses_a_result_nobody_reviewed(tmp_path, monkeypatch):
    """A result that is not itself a plan (a compute result, or a file that does
    not say what wrote it) is refused before connecting unless it is checked
    against a reviewed plan or the operator passes --unreviewed (c7c6e7ce); a
    plan file applies as before."""
    parts = [(T1, [[A1, A2], [A3]])]
    computed, untagged, planned = (tmp_path / n for n in ("c.json", "u.json", "p.json"))
    computed.write_text(json.dumps({**_result(parts), "source": "compute"}))
    untagged.write_text(json.dumps(_result(parts)))
    planned.write_text(json.dumps({**_result(parts), "source": "plan"}))
    manifest = tmp_path / "m.json"

    def no_connect(*_a, **_k):
        raise AssertionError("connected before checking the result was reviewed")

    monkeypatch.setattr(S, "connect", no_connect)
    for result_file in (computed, untagged):
        with pytest.raises(ValueError, match="is not a plan"):
            S.main(["apply", "--from", str(result_file), "--manifest", str(manifest)])
    assert not manifest.exists()

    class Connected(Exception):
        pass

    def connect(*_a, **_k):
        raise Connected

    monkeypatch.setattr(S, "connect", connect)
    for argv in (["--from", str(computed), "--unreviewed"],
                 ["--from", str(untagged), "--unreviewed"],
                 ["--from", str(planned)],
                 ["--from", str(computed), "--reviewed-plan", str(planned)]):
        with pytest.raises(Connected):
            S.main(["apply", *argv, "--manifest", str(manifest)])
    assert S.review_digest({"source": "plan"}) == (None, S.REVIEW_IS_PLAN)
    assert S.review_digest({}, unreviewed=True) == (None, S.REVIEW_NONE)


def test_apply_with_the_reviewed_digest_writes_and_records_it(db, script_db, seed_agent, tmp_path):
    _theme(db, seed_agent, (30, 25, 20))
    result, _ = S.plan(script_db, cap=CAP)
    assert result["source"] == "plan"
    digest = core.parts_digest(result)

    manifest = S.apply_result(script_db, result, tmp_path / "m.json", expect_digest=digest)

    assert manifest["themes"] and manifest["parts_digest"] == digest
    assert json.loads((tmp_path / "m.json").read_text())["parts_digest"] == digest


def test_reverse_keeps_a_column_added_after_the_apply(db, script_db, seed_agent, tmp_path):
    """A claim_themes column added between apply and reverse (a later Atlas item
    may add one) is not in the snapshot. Reverse leaves it as it is, rather
    than writing NULL into it or failing on its NOT NULL."""
    theme, _, _ = _theme(db, seed_agent, (30, 25, 20))
    before = _snapshot(db)
    result, _ = S.plan(script_db, cap=CAP)
    manifest = S.apply_result(script_db, result, tmp_path / "m.json")
    script_db.rollback()  # the ALTER below waits on any lock the script's session holds
    try:
        with db.cursor() as cur:
            cur.execute("ALTER TABLE claim_themes ADD COLUMN w1_added text NOT NULL "
                        "DEFAULT 'kept'")
            cur.execute("UPDATE claim_themes SET w1_added = 'changed' WHERE id = %s", (theme,))
        db.commit()

        S.reverse_manifest(script_db, manifest)

        with db.cursor() as cur:
            cur.execute("SELECT w1_added FROM claim_themes")
            assert [r[0] for r in cur.fetchall()] == ["changed"]
        db.rollback()
    finally:
        db.rollback()
        with db.cursor() as cur:
            cur.execute("ALTER TABLE claim_themes DROP COLUMN IF EXISTS w1_added")
        db.commit()
    assert _snapshot(db) == before


def test_the_cap_counts_current_members_only(db, script_db, seed_agent, tmp_path):
    """Superseded and duplicate-marked members keep their theme_id but are not
    drawn and cannot be clustered: they neither trigger a split nor overflow the
    kept part. (Current members without an embedding do count, and are placed;
    see test_apply_places_unembedded_members_under_the_cap.)"""
    under, _, _ = _theme(db, seed_agent, (35,), label="Mostly Retired", seed0=30, retired=20)
    over, groups, retired = _theme(db, seed_agent, (30, 25, 20), retired=15)

    result, report = S.plan(script_db, cap=CAP)
    assert [r["theme_id"] for r in report] == [over], "a theme of 35 current members is not over"
    assert report[0]["retired"] == 15 and report[0]["reaches_cap"]
    S.apply_result(script_db, result, tmp_path / "m.json")

    assert _theme_of(db, retired) == [over], "retired members stay with the kept part"
    assert _theme_of(db, groups[0]) == [over]
    with db.cursor() as cur:
        cur.execute("SELECT theme_id::text, count(*) FROM claims WHERE theme_id IS NOT NULL "
                    "AND is_current GROUP BY theme_id")
        current = dict(cur.fetchall())
    db.rollback()
    assert max(current.values()) <= CAP
    assert current[over] == 30 and current[under] == 35


def test_reverse_refuses_drift_unless_allowed(db, script_db, seed_agent, tmp_path):
    theme, _, _ = _theme(db, seed_agent, (30, 25, 20))
    before = _snapshot(db)
    result, _ = S.plan(script_db, cap=CAP)
    manifest = S.apply_result(script_db, result, tmp_path / "m.json")
    new_part = manifest["themes"][0]["new_parts"][0]["theme_id"]
    with db.cursor() as cur:
        late = _claim(cur, seed_agent, new_part, 2)  # assigned to a part after the apply
    db.commit()
    applied = _snapshot(db)

    with pytest.raises(ValueError, match="membership changed"):
        S.reverse_manifest(script_db, manifest)
    assert _snapshot(db) == applied, "a refused reverse must write nothing"

    S.reverse_manifest(script_db, manifest, allow_drift=True)
    sizes = _sizes(db)
    assert set(sizes) == {theme} and sizes[theme] == 76
    assert _theme_of(db, [late]) == [theme]
    assert _snapshot(db)[0] != before[0]  # count and centroid recomputed, not restored
    with db.cursor() as cur:
        cur.execute("SELECT claim_count, label FROM claim_themes WHERE id = %s", (theme,))
        assert cur.fetchone() == (76, PARENT_LABEL)
    db.rollback()


def test_manifest_of_an_uncommitted_apply_reverses_as_a_no_op(db, script_db, seed_agent, tmp_path,
                                                             monkeypatch):
    _theme(db, seed_agent, (30, 25, 20))
    before = _snapshot(db)
    result, _ = S.plan(script_db, cap=CAP)

    def crash(conn):
        raise RuntimeError("connection lost at commit")

    monkeypatch.setattr(S, "_commit", crash)
    with pytest.raises(RuntimeError):
        S.apply_result(script_db, result, tmp_path / "m.json")
    monkeypatch.undo()

    assert _snapshot(db) == before
    manifest = json.loads((tmp_path / "m.json").read_text())  # written before the commit
    assert S.reverse_manifest(script_db, manifest) == [
        {"parent_id": manifest["themes"][0]["parent_id"], "status": "nothing to reverse"}]
    assert _snapshot(db) == before


def test_a_session_under_row_security_is_refused(db):
    """The application role sees a subset of claims under forced RLS; the guard
    asks the database (epigraph_bypass) and refuses it."""
    with db.cursor() as cur:
        cur.execute("SET SESSION AUTHORIZATION epigraph_app")
    db.commit()
    try:
        with pytest.raises(SystemExit, match="does not bypass row-level security"):
            S.require_maintenance_session(db)
    finally:
        db.rollback()
        with db.cursor() as cur:
            cur.execute("RESET SESSION AUTHORIZATION")
        db.commit()
    S.require_maintenance_session(db)  # the fixture's own session passes


def test_the_maintenance_login_passes_the_guard_by_epigraph_bypass(script_db):
    """The production session (a NON-superuser login in epigraph_maintenance,
    tests/db_roles.py) is admitted by the database's epigraph_bypass(), not by
    a superuser's privilege: the guard's own branch for it runs here."""
    with script_db.cursor() as cur:
        cur.execute("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = session_user")
        privileged = cur.fetchone()[0]
    script_db.rollback()
    if db_roles.REQUIRE_DB:
        assert not privileged, "CI must run the scripts as the maintenance login"
    S.require_maintenance_session(script_db)


@pytest.fixture
def bypassrls_login(db):
    """A DSN for a throwaway BYPASSRLS login that may SET ROLE epigraph_app.
    Roles are cluster-wide, so only on CI's disposable cluster; the password is
    random, the login expires within the hour and is dropped with the test."""
    if not db_roles.REQUIRE_DB:
        pytest.skip("creates a cluster-wide login; only with EPIGRAPH_PYTEST_REQUIRE_DB=1")
    name, password = f"epigraph_test_bypassrls_{uuid.uuid4().hex[:12]}", uuid.uuid4().hex
    with db.cursor() as cur:
        cur.execute("SELECT (now() + interval '1 hour')::text")
        until = cur.fetchone()[0]
        cur.execute(f"CREATE ROLE {name} LOGIN BYPASSRLS PASSWORD %s VALID UNTIL %s",
                    (password, until))
        cur.execute(f"GRANT epigraph_app TO {name}")
    db.commit()
    parts = urllib.parse.urlsplit(TEST_DSN)
    host = parts.netloc.rpartition("@")[2]
    yield urllib.parse.urlunsplit(parts._replace(netloc=f"{name}:{password}@{host}"))
    db.rollback()
    with db.cursor() as cur:
        cur.execute(f"DROP ROLE {name}")
    db.commit()


def _session(dsn, **kwargs):
    return contextlib.closing(psycopg2.connect(dsn, **kwargs))


def test_a_bypassrls_login_with_an_ordinary_role_set_is_refused(bypassrls_login):
    """PostgreSQL applies BYPASSRLS to the current role, so this session's
    DELETEs are narrowed although its login has the attribute."""
    with _session(bypassrls_login) as conn:
        S.require_maintenance_session(conn)  # with no role set it sees everything
    with _session(bypassrls_login, options="-c role=epigraph_app") as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT current_user, row_security_active('public.claims')")
            assert cur.fetchone() == ("epigraph_app", True), "the premise"
        conn.rollback()
        with pytest.raises(SystemExit, match="does not bypass row-level security"):
            S.require_maintenance_session(conn)


def test_a_superuser_with_a_role_set_still_passes_by_epigraph_bypass(db):
    with db.cursor() as cur:
        cur.execute("SELECT rolsuper FROM pg_roles WHERE rolname = session_user")
        if not cur.fetchone()[0]:
            pytest.skip("the fixture login is not a superuser")
    db.rollback()
    with _session(TEST_DSN, options="-c role=epigraph_app") as conn:
        S.require_maintenance_session(conn)


# ── DB-free: the off-box compute step, names, the role guard ──


def _write_export(dirpath, themes, cap):
    """An export directory as `theme_cap_split.py export` writes it."""
    index = {"format": core.EXPORT_FORMAT, "cap": cap, "seed": 42, "themes": []}
    for theme_id, (ids, x) in themes.items():
        core.write_theme_npz(pathlib.Path(dirpath) / f"{theme_id}.npz", ids, x)
        index["themes"].append({"theme_id": theme_id, "embedded": len(ids)})
    (pathlib.Path(dirpath) / "export.json").write_text(json.dumps(index))


def test_compute_runs_without_db_driver(tmp_path):
    """`compute` is the off-box step: it must run where no DB driver exists."""
    ids, x, _ = _blobs(n_blobs=3, per_blob=40, dim=16)
    theme = str(uuid.uuid4())
    _write_export(tmp_path, {theme: (ids, x)}, cap=50)
    out = tmp_path / "result.json"
    # Blocking the modules makes any import of them raise ImportError.
    runner = (
        "import sys, runpy\n"
        "for m in ('psycopg2', 'theme_lib', 'maintenance_dsn'):\n"
        "    sys.modules[m] = None\n"
        f"sys.argv = ['theme_cap_split.py', 'compute', '--from', {str(tmp_path)!r}, "
        f"'--out', {str(out)!r}]\n"
        f"sys.path.insert(0, {str(REPO / 'scripts')!r})\n"
        f"runpy.run_path({str(REPO / 'scripts' / 'theme_cap_split.py')!r}, run_name='__main__')\n"
    )
    proc = subprocess.run([sys.executable, "-c", runner], capture_output=True, text=True,
                          env={**os.environ, "PYTHONPATH": ""})
    assert proc.returncode == 0, proc.stderr

    result = json.loads(out.read_text())
    assert result["format"] == core.RESULT_FORMAT and result["source"] == "compute"
    (entry,) = result["themes"]
    assert entry["theme_id"] == theme
    assert all(len(p) <= 50 for p in entry["parts"])
    assert entry["parts"] == core.split_to_cap(ids, x, cap=50, seed=42)


@pytest.mark.parametrize("parent", [
    "Surface Science",
    "A very long theme name that already runs well past the sixty character limit",
    "cluster-split-1234abcd-0",
    "auto-17",
    "Surface Science · part 2",
])
def test_part_labels_are_neutral_and_not_placeholders(parent):
    for path in ([0], [1], [1, 0], [3, 11]):
        label = S.part_label(parent, path)
        assert len(label) < 60
        # A placeholder is renamed by label_themes_llm's default run from member
        # text, which is the D-PR16 leak; W8 names these parts instead.
        assert not L.is_placeholder_label(label), label
        assert label.endswith(" · part " + ".".join(str(p + 1) for p in path))


def test_part_label_keeps_a_named_parent_and_drops_its_old_suffix():
    assert S.part_label("Surface Science", [1]) == "Surface Science · part 2"
    assert S.part_label("Surface Science · part 2", [1, 0]) == "Surface Science · part 2.1"


@pytest.mark.parametrize("dsn", [
    "postgres://epigraph_app:pw@db/epigraph",
    "postgresql://epigraph_app@localhost:5432/epigraph",
    "host=db user=epigraph_app dbname=epigraph",
])
def test_application_role_dsn_is_refused(dsn):
    with pytest.raises(SystemExit, match="maintenance"):
        S.refuse_application_role(dsn)


@pytest.mark.parametrize("dsn", [
    "postgres://maintenance:pw@db/epigraph",
    "postgres://epigraph:epigraph@localhost/epigraph_py_test",
    "host=db user=someone dbname=epigraph",
])
def test_other_dsns_pass_the_role_guard(dsn):
    S.refuse_application_role(dsn)


# ── offbox: the nightly's hook (backlog 691d283a) ───────────────────────────

OFFBOX_ALLOWED_ENV = {"PATH", "HOME", "LANG", "PWD", "SHLVL", "_", "OLDPWD"}


def _offbox_command(tmp_path, body=None):
    """A fake off-box command that records its argv, environment and the
    export's file names, then runs the reference command
    (scripts/atlas_offbox_compute.py) unless `body` replaces that."""
    log = tmp_path / "cmd"
    log.mkdir()
    ref = REPO / "scripts" / "atlas_offbox_compute.py"
    run = body or f'exec {sys.executable} {ref} "$@"'
    cmd = tmp_path / "offbox.sh"
    cmd.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > {log}/args\nenv > {log}/env\n'
                   f'ls "$2" > {log}/listing\n{run}\n')
    cmd.chmod(0o700)
    return cmd, log


def _work_dir(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    work.chmod(0o700)
    return work


def _offbox_argv(cmd, work):
    return ["offbox", "--database-url", script_dsn(), "--cap", str(CAP),
            "--command", str(cmd), "--work-dir", str(work)]


def test_offbox_splits_through_the_command_with_no_credentials_and_reverses(
        db, seed_agent, tmp_path, monkeypatch):
    big, _, _ = _theme(db, seed_agent, (30, 25, 20))
    _theme(db, seed_agent, (12,), label="Small Theme", seed0=20)
    before = _snapshot(db)
    # Credentials in our environment, which the command must not inherit.
    monkeypatch.setenv("MAINTENANCE_DATABASE_URL", script_dsn())
    monkeypatch.setenv("DATABASE_URL", script_dsn())
    cmd, log = _offbox_command(tmp_path)
    work = _work_dir(tmp_path)

    out, _ = _run(_offbox_argv(cmd, work))

    report = json.loads(out)
    assert report["status"] == "applied" and report["exported"] == [big], report
    assert report["review"] == S.REVIEW_OFFBOX
    parts = [p["theme_id"] for t in report["themes"] for p in t["new_parts"]]
    assert report["touched_theme_ids"] == sorted([big, *parts]) and parts, report
    assert report["rebuild_next"] == S.REBUILD_STEPS
    assert max(_sizes(db).values()) <= CAP
    manifest = json.loads((work / "manifest.json").read_text())
    assert manifest["review"] == S.REVIEW_OFFBOX
    # The call: kind, export, result; the export held ids and embeddings only
    # and is gone; the environment carried none of our variables.
    args = (log / "args").read_text().split("\n")[:3]
    assert args == ["theme-cap", str(work / "export"), str(work / "result.json")]
    assert not (work / "export").exists(), "the export (embeddings) outlived the call"
    assert sorted((log / "listing").read_text().split()) == sorted([f"{big}.npz", "export.json"])
    env = (log / "env").read_text()
    assert {line.split("=", 1)[0] for line in env.splitlines()} <= OFFBOX_ALLOWED_ENV, env
    assert "DATABASE_URL" not in env and script_dsn() not in env

    _run(["reverse", "--database-url", script_dsn(), "--manifest", str(work / "manifest.json")])
    assert _snapshot(db) == before, "the offbox apply did not reverse exactly"


@pytest.mark.parametrize("body", [
    # a result that leaves out the exported theme (would read as "nothing to split")
    "printf '{\"format\": \"theme-cap-result/1\", \"cap\": 40, \"seed\": 42, "
    "\"themes\": []}' > \"$3\"",
    # a result for a theme that was not exported
    "printf '{\"format\": \"theme-cap-result/1\", \"cap\": 40, \"seed\": 42, \"themes\": "
    "[{\"theme_id\": \"" + str(uuid.UUID(int=7)) + "\", \"parts\": []}]}' > \"$3\"",
    # a command that fails
    "exit 1",
])
def test_offbox_refuses_a_bad_command_and_writes_nothing(db, seed_agent, tmp_path, body):
    _theme(db, seed_agent, (30, 25, 20))
    before = _snapshot(db)
    cmd, _ = _offbox_command(tmp_path, body)
    work = _work_dir(tmp_path)

    with pytest.raises((ValueError, subprocess.CalledProcessError)):
        _run(_offbox_argv(cmd, work))

    assert _snapshot(db) == before
    assert not (work / "export").exists(), "the export outlived a failed call"
    assert not (work / "manifest.json").exists()


def test_offbox_refuses_a_work_directory_others_can_read(db, seed_agent, tmp_path):
    _theme(db, seed_agent, (30, 25, 20))
    cmd, log = _offbox_command(tmp_path)
    work = _work_dir(tmp_path)
    work.chmod(0o750)

    with pytest.raises(ValueError, match="owner-only"):
        _run(_offbox_argv(cmd, work))

    assert not (log / "args").exists() and not (work / "export").exists()


def test_offbox_command_past_the_timeout_is_killed_with_its_group(tmp_path):
    """A wrapper that backgrounds a copy (or an ssh) must not outlive the
    timeout: the command's whole process group is killed."""
    import time

    marker = tmp_path / "survived"
    cmd = tmp_path / "slow.sh"
    cmd.write_text(f"#!/bin/sh\n(sleep 2; touch {marker}) &\nsleep 30\n")
    cmd.chmod(0o700)
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        S.run_offbox_command(cmd, tmp_path / "export", tmp_path / "result.json", timeout=1)
    assert time.monotonic() - started < 5
    time.sleep(3)
    assert not marker.exists(), "a process of the command's group outlived the timeout"


def _edit_result_body(tmp_path, edit, theme):
    """A fake command body: the reference compute, then `edit` (Python source
    run with `d`, the result document, and `t`, `theme`) rewrites the result
    before the script reads it."""
    ref = REPO / "scripts" / "atlas_offbox_compute.py"
    prog = tmp_path / "edit.py"
    prog.write_text("import json, sys\np = sys.argv[1]\nd = json.load(open(p))\n"
                    "t = sys.argv[2]\n" + edit + "\njson.dump(d, open(p, 'w'))\n")
    return (f'{sys.executable} {ref} "$@" || exit 1\n'
            f'exec {sys.executable} {prog} "$3" {theme}')


def test_offbox_skips_a_theme_whose_members_changed_and_splits_the_rest(
        db, seed_agent, tmp_path):
    """Review finding 2: a member of one theme changing while the command
    ran (here its result leaves one claim out, as when that claim arrived
    after the export) skips THAT theme, untouched and reported, and still
    applies the other theme's split, which reverses exactly."""
    changed, _, _ = _theme(db, seed_agent, (30, 25, 20))
    other, _, _ = _theme(db, seed_agent, (28, 22, 20), label="Other Theme", seed0=40)
    before = _snapshot(db)
    sizes_before = _sizes(db)
    edit = ("e = [x for x in d['themes'] if x['theme_id'] == t][0]\n"
            "e['parts'][-1] = e['parts'][-1][:-1]")
    cmd, _ = _offbox_command(tmp_path, _edit_result_body(tmp_path, edit, changed))
    work = _work_dir(tmp_path)

    out, _ = _run(_offbox_argv(cmd, work))

    report = json.loads(out)
    assert report["status"] == "applied", report
    assert report["exported"] == sorted([changed, other]), report
    assert report["skipped_changed"] == [changed], report
    assert [t["parent_id"] for t in report["themes"]] == [other], report
    sizes = _sizes(db)
    assert sizes[changed] == sizes_before[changed], "the changed theme was touched"
    assert sizes[other] <= CAP and len(sizes) > len(sizes_before), sizes
    manifest = json.loads((work / "manifest.json").read_text())
    assert manifest["skipped_changed"] == [changed]

    _run(["reverse", "--database-url", script_dsn(), "--manifest", str(work / "manifest.json")])
    assert _snapshot(db) == before, "the offbox apply did not reverse exactly"


def test_offbox_still_refuses_a_result_that_covers_the_members_but_breaks_the_cap(
        db, seed_agent, tmp_path):
    """The skip is for churn only: parts that cover the live members exactly
    but break another check (here one part over the cap) are a broken
    compute, refused whole, nothing written."""
    big, _, _ = _theme(db, seed_agent, (30, 25, 20))
    other, _, _ = _theme(db, seed_agent, (28, 22, 20), label="Other Theme", seed0=40)
    before = _snapshot(db)
    edit = ("e = [x for x in d['themes'] if x['theme_id'] == t][0]\n"
            "e['parts'] = [[c for part in e['parts'] for c in part]]")
    cmd, _ = _offbox_command(tmp_path, _edit_result_body(tmp_path, edit, big))
    work = _work_dir(tmp_path)

    with pytest.raises(ValueError, match="over the cap"):
        _run(_offbox_argv(cmd, work))

    assert _snapshot(db) == before
    assert not (work / "manifest.json").exists()


# ── the rebuild after a nightly split (backlog 30633061) ────────────────────

def _bin(name):
    """The workspace binary `name`; CI's python job builds it. Missing: a
    failure there, a skip on a checkout that has not built it."""
    target = pathlib.Path(os.environ.get("CARGO_TARGET_DIR") or REPO / "target")
    path = target / "debug" / name
    if not path.is_file():
        reason = f"{name} is not built (cargo build --bin {name})"
        if db_roles.REQUIRE_DB:
            pytest.fail(f"EPIGRAPH_PYTEST_REQUIRE_DB=1 but {reason}", pytrace=False)
        pytest.skip(reason)
    return str(path)


def _operate(argv, also_ok=None):
    """Run one binary as its timer does, on the maintenance login; its JSON.
    `also_ok` is an exit code allowed besides 0."""
    env = {**os.environ, "DATABASE_URL": script_dsn(), "MAINTENANCE_DATABASE_URL": script_dsn()}
    done = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=300)
    assert done.returncode in (0, also_ok), f"{argv[0]}: {done.stdout}\n{done.stderr}"
    return json.loads(done.stdout)


def _drain():
    """Run the one pending clustering job. The fixture's claims queue embedding
    jobs, which a drain with no embedding provider leaves waiting and reports
    with exit 4; nothing else may be left or fail."""
    report = _operate([_bin("drain_jobs")], also_ok=4)
    assert report["completed"] == 1 and report["failures"] == [], report
    assert set(report["pending_unregistered"]) <= {"embedding_generation"}, report


def _derived(db):
    """({theme: claims in its neighbourhoods}, {theme: members it was placed
    with}) of the newest clustering run and the newest layout run."""
    with db.cursor() as cur:
        cur.execute("SELECT theme_id::text, sum(size)::int FROM graph_neighborhoods WHERE run_id = "
                    "(SELECT run_id FROM graph_cluster_runs ORDER BY completed_at DESC LIMIT 1) "
                    "GROUP BY 1")
        neighbourhoods = dict(cur.fetchall())
        cur.execute("SELECT theme_id::text, public_member_count::int FROM atlas_layout_themes "
                    "WHERE run_id = (SELECT id FROM atlas_layout_runs "
                    "ORDER BY completed_at DESC, id DESC LIMIT 1)")
        placed = dict(cur.fetchall())
    db.rollback()
    return neighbourhoods, placed


@pytest.fixture
def clean_runs(db):
    """No clustering run, layout run or pending clustering job, before and
    after (a later test may read the newest run), and no embedding on the
    claims earlier tests left unthemed: the nightly's own assignment step
    would place those in this test's themes."""
    def wipe():
        db.rollback()
        with db.cursor() as cur:
            cur.execute("DELETE FROM jobs WHERE job_type = 'cluster_graph'")
            cur.execute("DELETE FROM graph_cluster_runs")
            cur.execute("DELETE FROM atlas_layout_runs")
            cur.execute("UPDATE claims SET embedding = NULL "
                        "WHERE theme_id IS NULL AND embedding IS NOT NULL")
        db.commit()
    wipe()
    yield
    wipe()


def test_a_nightly_split_is_rebuilt_by_the_job_it_enqueues_and_a_new_layout(
        db, seed_agent, tmp_path, clean_runs):
    """Backlog 30633061, end to end with the real binaries: `atlas_nightly`
    splits an over-cap theme through this script and, with
    `--enqueue-cluster-graph`, enqueues the clustering run; `drain_jobs` and `atlas_layout --apply` then leave the parent and
    every new part with neighbourhood and layout rows that match the members
    each has now."""
    nightly, layout, enqueue = (_bin(b) for b in ("atlas_nightly", "atlas_layout", "enqueue_job"))
    big, _, _ = _theme(db, seed_agent, (30, 25, 20))
    small, _, _ = _theme(db, seed_agent, (12,), label="Small Theme", seed0=20)
    _operate([enqueue, "--job", '{"ClusterGraph":{"resolution":1.0,"retain_runs":3}}'])
    _drain()
    _operate([layout, "--apply"])
    whole = {big: 75, small: 12}
    assert _derived(db) == (whole, whole), "CALIBRATION: both derived sets describe the whole theme"
    cmd, _ = _offbox_command(tmp_path)

    night = _operate([nightly, "--apply", "--theme-cap", str(CAP), "--offbox-command", str(cmd),
                      "--offbox-dir", str(_work_dir(tmp_path)),
                      "--theme-cap-split", str(REPO / "scripts" / "theme_cap_split.py"),
                      "--python", sys.executable, "--enqueue-cluster-graph"])

    split = night["themes"]["split"]
    assert split["status"] == "applied", night
    assert split["cluster_graph"]["status"] == "enqueued", night
    touched = split["rebuild"]["touched_theme_ids"]
    assert touched == split["report"]["touched_theme_ids"], split
    assert split["rebuild"]["rebuild_next"] == S.REBUILD_STEPS, split
    assert big in touched and len(touched) == 3 and small not in touched, split
    now = _sizes(db)
    assert set(now) == {*touched, small} and max(now.values()) <= CAP, now
    assert _derived(db) == (whole, whole), "CALIBRATION: the split alone leaves both stale"

    _drain()
    _operate([layout, "--apply"])

    assert _derived(db) == (now, now)

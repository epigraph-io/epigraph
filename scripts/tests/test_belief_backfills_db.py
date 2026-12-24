"""DB arm: what the belief backfill scripts select, skip and repeat.

Five operator scripts select rows of `mass_functions`. These tests run them
against a REAL migrated database, on the maintenance login (tests/db_roles.py),
over fixture rows, and read the rows back:

  * every one that rewrites skips a RETRACTED row. Migration 184 refuses a rewrite of its
    strength or tag, so one in scope used to abort the whole run;
  * backfill_source_strength.py only reports, and lists every NULL row no rule
    can classify;
  * backfill_intra_source_evidence_discount.py writes only labels whose writer
    leaves the discount out, applies a decimal per-frame factor, discounts a row
    once however often it runs, and never commits without the list of affected
    claims;
  * migrate_provenance_bba.py fills a batch with pairs that will be written.

Uses the CI-provisioned `_test` database and skips without it, the
test_link_mass_function_evidence_db.py shape. The scripts act on the whole
database, so assertions name fixture rows, never global counts.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import uuid

import pytest

REQUIRE_DB = os.environ.get("EPIGRAPH_PYTEST_REQUIRE_DB") == "1"


def _unavailable(reason: str, **kw):
    if REQUIRE_DB:
        pytest.fail(f"EPIGRAPH_PYTEST_REQUIRE_DB=1 but {reason}", pytrace=False)
    pytest.skip(reason, **kw)


try:
    import psycopg2
    from psycopg2.extras import RealDictCursor
except ImportError:
    _unavailable("psycopg2 is not installed", allow_module_level=True)

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "scripts"))
import backfill_intra_source_evidence_discount as discount  # noqa: E402
import migrate_provenance_bba as mpb  # noqa: E402

from tests import db_roles  # noqa: E402

TEST_DSN = os.environ.get("DEDUP_TEST_DATABASE_URL", "")

# Same guard as tests/dedup: the scripts under test UPDATE every eligible row,
# so they must never be pointed at a real corpus.
if not (TEST_DSN.rstrip("/").endswith("_test") or "/_sqlx_test" in TEST_DSN):
    _unavailable(
        "DEDUP_TEST_DATABASE_URL must name a database ending in `_test`",
        allow_module_level=True,
    )

GLOBAL_FACTOR = 0.3


class World:
    def __init__(self, cur, tmp_path):
        self.cur = cur
        self.tmp_path = tmp_path
        self.claims, self.frames, self.papers, self.rows = [], [], [], []
        # The factor under test is pinned here, not read from the shipped file.
        self.calibration = tmp_path / "calibration.toml"
        self.calibration.write_text(
            f"[evidence_locality]\nintra_evidence_locality_factor = {GLOBAL_FACTOR}\n"
        )
        self.agent = str(uuid.uuid4())
        cur.execute(
            "INSERT INTO agents (id, public_key, agent_type) VALUES (%s, %s, 'system')",
            (self.agent, psycopg2.Binary(os.urandom(32))),
        )
        cur.execute(
            "INSERT INTO groups (display_name, did_key, public_key, kind, created_by_agent_id) "
            "VALUES (%s, 'did:epigraph:personal:' || %s, ''::bytea, 'personal', %s) "
            "RETURNING id::text AS id",
            (f"backfills-db:{self.agent}", self.agent, self.agent),
        )
        self.group = cur.fetchone()["id"]
        cur.execute(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) "
            "VALUES (%s, %s, ''::bytea, 0, 'admin')",
            (self.group, self.agent),
        )

    def frame(self, factor=None):
        """A binary frame, with a per-frame locality factor when given."""
        props = {} if factor is None else {"intra_evidence_locality_factor": factor}
        self.cur.execute(
            "INSERT INTO frames (name, hypotheses, properties) "
            "VALUES (%s, ARRAY['h0','h1']::text[], %s::jsonb) RETURNING id::text AS id",
            (f"backfills-db-{uuid.uuid4()}", json.dumps(props)),
        )
        self.frames.append(self.cur.fetchone()["id"])
        return self.frames[-1]

    def claim(self, truth=0.5, cid=None):
        cid = cid or str(uuid.uuid4())
        self.cur.execute(
            "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, "
            "                    visibility, owner_group_id) "
            "VALUES (%s, %s, %s, %s, %s, true, 'public', %s)",
            (cid, f"backfills-db {cid}", psycopg2.Binary(os.urandom(32)), truth, self.agent,
             self.group),
        )
        self.claims.append(cid)
        return cid

    def evidence(self, claim, doi=None):
        self.cur.execute(
            "INSERT INTO evidence (content_hash, evidence_type, claim_id, raw_content, properties) "
            "VALUES (%s, 'document', %s, 'backfills-db fixture', %s::jsonb)",
            (psycopg2.Binary(os.urandom(32)), claim, json.dumps({"doi": doi} if doi else {})),
        )

    def intra_claim(self, paper="{doi}", cited="{doi}", link="NULL"):
        """A claim whose evidence cites the paper that asserts it. `paper` and
        `cited` are the two spellings of its DOI; `link` the edge's valid_to."""
        claim, doi = self.claim(), f"10.5555/backfills-db-{uuid.uuid4()}"
        self.cur.execute(
            "INSERT INTO papers (doi, title) VALUES (%s, 'backfills-db') RETURNING id::text AS id",
            (paper.format(doi=doi),),
        )
        self.papers.append(self.cur.fetchone()["id"])
        self.cur.execute(
            "INSERT INTO edges "
            "(source_id, target_id, source_type, target_type, relationship, valid_to) "
            f"VALUES (%s, %s, 'paper', 'claim', 'asserts', {link})",
            (self.papers[-1], claim),
        )
        self.evidence(claim, cited.format(doi=doi))
        return claim

    def bba(self, claim, frame, *, retracted=False, method="auto_wire", strength=None,
            etype=None, tag="unknown", baked=False):
        self.cur.execute(
            "INSERT INTO mass_functions "
            "(claim_id, frame_id, source_agent_id, masses, conflict_k, combination_method, "
            " source_strength, evidence_type, locality_tag, class_weight_baked) "
            "VALUES (%s, %s, %s, '{\"0\": 0.6, \"0,1\": 0.4}'::jsonb, 0.0, %s, %s, %s, %s, %s) "
            "RETURNING id::text AS id",
            (claim, frame, self.agent, method, strength, etype, tag, baked),
        )
        row = self.cur.fetchone()["id"]
        self.rows.append(row)
        if retracted:
            self._retract(row)
        return row

    def _retract(self, row):
        """Migration 184's definer, on the application role stamped as a writer
        of the row's owning group, the way production retracts a row."""
        self.cur.execute("SET SESSION AUTHORIZATION epigraph_app")
        try:
            self.cur.execute(
                "SELECT set_config('epigraph.group_ids', %s, false), "
                "       set_config('epigraph.writable_group_ids', %s, false), "
                "       set_config('epigraph.principal_id', %s, false)",
                (self.group, self.group, self.agent),
            )
            self.cur.execute(
                "SELECT public.epigraph_retract_mass_function(%s::uuid, %s, NULL, NULL) AS out",
                (row, "backfills-db fixture"),
            )
            out = self.cur.fetchone()["out"]
            assert out["status"] == "retracted", out
        finally:
            self.cur.execute(
                "SELECT set_config('epigraph.group_ids', '', false), "
                "       set_config('epigraph.writable_group_ids', '', false), "
                "       set_config('epigraph.principal_id', '', false)"
            )
            self.cur.execute("RESET SESSION AUTHORIZATION")

    def get(self, row, column="source_strength"):
        self.cur.execute(f"SELECT {column} AS v FROM mass_functions WHERE id = %s", (row,))
        return self.cur.fetchone()["v"]

    def run(self, script, *args):
        """The script as an operator runs it, on the maintenance login."""
        return subprocess.run(
            [sys.executable, str(REPO / "scripts" / script),
             "--database-url", db_roles.script_dsn(TEST_DSN), *map(str, args)],
            capture_output=True, text=True, timeout=300, cwd=str(REPO),
        )

    def discount(self, *args, out=None):
        """One committed discount run; its affected-claims file."""
        out = out or self.tmp_path / f"affected-{uuid.uuid4()}.txt"
        proc = self.run("backfill_intra_source_evidence_discount.py", "--execute",
                        "--calibration", self.calibration, "--affected-claims-out", out, *args)
        return proc, out


def ok(proc):
    assert proc.returncode == 0, proc.stdout[-3000:] + proc.stderr[-3000:]
    return proc.stdout


@pytest.fixture
def world(tmp_path):
    try:
        # MAINTENANCE-DSN-EXEMPT: a test fixture on the CI-provisioned disposable
        # `_test` database (guarded above), not an operator script; it never
        # reads a deployment's DSN.
        conn = psycopg2.connect(TEST_DSN)
    except Exception as e:  # noqa: BLE001
        _unavailable(f"test DB unavailable: {e}")
    conn.autocommit = True
    cur = conn.cursor(cursor_factory=RealDictCursor)
    # Without 184's guard "a retracted row does not abort the run" is vacuous.
    cur.execute(
        "SELECT EXISTS (SELECT 1 FROM pg_trigger "
        "                WHERE tgrelid = 'public.mass_functions'::regclass "
        "                  AND tgname = 'mass_functions_retracted_rewrite_guard') AS guard"
    )
    if not cur.fetchone()["guard"]:
        _unavailable("the test database lacks migration 184's rewrite guard")

    w = World(cur, tmp_path)
    yield w

    # Teardown: a retracted row goes only through the purge definer (194). The
    # agent, its group and the audit rows stay (security_events is append-only).
    cur.execute(
        "SELECT public.epigraph_purge_mass_functions("
        "  ARRAY(SELECT id FROM mass_functions WHERE claim_id = ANY(%s::uuid[])), "
        "  'backfills-db teardown')",
        (w.claims,),
    )
    cur.execute(
        "DELETE FROM edges WHERE source_type = 'paper' AND source_id = ANY(%s::uuid[])",
        (w.papers,),
    )
    cur.execute("DELETE FROM claims WHERE id = ANY(%s::uuid[])", (w.claims,))
    cur.execute("DELETE FROM papers WHERE id = ANY(%s::uuid[])", (w.papers,))
    cur.execute("DELETE FROM frames WHERE id = ANY(%s::uuid[])", (w.frames,))
    conn.close()


# --- backfill_source_strength.py ---------------------------------------------


def test_strength_reports_every_class_and_changes_nothing(world):
    frame = world.frame()
    rows = {
        "retracted": world.bba(world.claim(), frame, retracted=True),
        "typed": world.bba(world.claim(), frame, etype="empirical"),
        "baked": world.bba(world.claim(), frame, baked=True),
        # Before the column was filled, the auto-wire put the weight in the masses.
        "auto_wire": world.bba(world.claim(), frame),
        "Dempster": world.bba(world.claim(), frame, method="Dempster"),
        "<no label>": world.bba(world.claim(), frame, method=None),
    }
    for claim in world.claims:
        world.evidence(claim)
    undecidable = {"auto_wire", "Dempster", "<no label>"}
    out = world.tmp_path / "undecidable.tsv"

    ok(world.run("backfill_source_strength.py", "--undecidable-out", out))

    listed = {line.split("\t")[0]: line.split("\t")[2] for line in out.read_text().splitlines()}
    assert {name: listed.get(row) for name, row in rows.items()} == {
        name: name if name in undecidable else None for name in rows}
    assert {name: world.get(row) for name, row in rows.items()} == dict.fromkeys(rows)
    assert world.run("backfill_source_strength.py", "--execute").returncode == 2, "no such flag"


# --- backfill_intra_source_evidence_discount.py ------------------------------


@pytest.mark.parametrize("override, expected", [
    (0.5, 0.425), ("0.5", 0.425), (".5", 0.425), ("5e-1", 0.425),
    (None, 0.255), ("half", 0.255),
])
def test_discount_applies_the_frames_own_factor(world, override, expected):
    row = world.bba(world.intra_claim(), world.frame(override), strength=0.85)
    ok(world.discount()[0])
    assert world.get(row) == pytest.approx(expected)


@pytest.mark.parametrize("scopes", [("all", "all"), ("1.0", "0.3"), ("1.0", "0.5")])
def test_discount_is_applied_once_however_often_it_runs(world, scopes):
    plain, halved = world.frame(), world.frame(0.5)
    rows = [world.bba(world.intra_claim(), f, strength=1.0) for f in (plain, halved)]
    for scope in scopes:
        # A row this run must discount, so it reaches its UPDATE. None exists at
        # 0.3: under the global factor that is always 1.0 * 0.3.
        clear = {"all": 0.85, "1.0": 1.0, "0.5": 0.5}.get(scope)
        if clear:
            fresh = world.bba(world.intra_claim(), world.frame(0.9), strength=clear)
        ok(world.discount("--scope", scope)[0])
        if clear:
            assert world.get(fresh) == pytest.approx(clear * 0.9)
    assert [world.get(r) for r in rows] == pytest.approx([0.3, 0.5])


def test_discount_leaves_and_counts_a_value_the_global_factor_may_have_produced(world):
    # 0.3 is no tier * 0.7, but an earlier run at the global 0.3 makes it.
    frame = world.frame(0.7)
    maybe = world.bba(world.intra_claim(), frame, strength=0.3)
    clear = world.bba(world.intra_claim(), frame, strength=0.6)
    out = ok(world.discount("--scope", "all")[0])
    assert "that may already be discounted" in out
    assert world.get(maybe) == pytest.approx(0.3)
    assert world.get(clear) == pytest.approx(0.42)


# What each writer's 1.0 means is in the script's docstring. None: no label.
LABELS = ["auto_wire", "auto_cdst", None, "discount", "truth_value_seed", "edge_factor",
          "propagated_from_neighbor", "propagated_from_parent", "Dempster"]


@pytest.mark.parametrize("scope", ["1.0", "all"])
def test_discount_writes_only_labels_whose_writer_left_it_out(world, scope):
    rows = {m: world.bba(world.intra_claim(), world.frame(), method=m, strength=1.0)
            for m in LABELS}
    dry = ok(world.run("backfill_intra_source_evidence_discount.py", "--scope", scope,
                       "--calibration", world.calibration))
    assert all(world.get(r) == 1.0 for r in rows.values()), "a dry run writes nothing"
    counted = dict(line.split() for line in dry.replace("<no label>", "None").splitlines()
                   if line.startswith("    ") and len(line.split()) == 2)
    for label in LABELS:
        assert (int(counted.get(str(label), 0)) >= 1) == (label != "auto_wire"), (label, dry)
    ok(world.discount("--scope", scope)[0])
    assert {m: world.get(r) for m, r in rows.items()} == {
        m: pytest.approx(0.3) if m == "auto_wire" else 1.0 for m in LABELS}


def test_discount_refuses_a_frame_factor_that_is_not_a_discount(world):
    grows = world.bba(world.intra_claim(), world.frame(1.5), strength=0.5)
    fine = world.bba(world.intra_claim(), world.frame(), strength=0.5)
    # A skipped row's frame does not stop the run.
    world.bba(world.intra_claim(), world.frame(2.5), strength=0.5, method="discount")
    proc, out = world.discount("--scope", "all")
    assert proc.returncode == 1 and "REFUSED" in proc.stderr, proc.stdout + proc.stderr
    assert "= 1.5" in proc.stderr and "2.5" not in proc.stderr
    assert not out.exists()
    assert (world.get(grows), world.get(fine)) == (0.5, 0.5)


def test_discount_skips_a_frame_whose_factor_is_one(world):
    claim = world.intra_claim()
    row = world.bba(claim, world.frame(1), strength=0.85)
    other = world.bba(world.intra_claim(), world.frame(), strength=0.85)
    proc, out = world.discount()
    assert "factor is 1" in ok(proc)
    assert world.get(row) == 0.85 and claim not in out.read_text()
    assert world.get(other) == pytest.approx(0.255)


def test_a_global_factor_of_one_does_not_make_every_row_look_discounted(world):
    row = world.bba(world.intra_claim(), world.frame(0.5), strength=0.85)
    no_discount = world.tmp_path / "one.toml"
    no_discount.write_text("[evidence_locality]\nintra_evidence_locality_factor = 1.0\n")
    ok(world.discount("--calibration", no_discount)[0])
    assert world.get(row) == pytest.approx(0.425)


SAME_PAPER = [("{doi}", "https://doi.org/{doi}"), ("doi:{doi}", "{doi}/"),
              ("{doi}", "DOI: http://DX.doi.org/{doi} "), ("https://ex.org/{doi}",) * 2]
NOT_THE_PAPER = [("{doi}", "{doi}0"), ("unknown", "Unknown"),
                 ("https://ex.org/a/{doi}", "https://ex.org/A/{doi}")]


@pytest.mark.parametrize("paper, cited, link, intra", [
    *((p, c, "NULL", True) for p, c in SAME_PAPER),
    *((p, c, "NULL", False) for p, c in NOT_THE_PAPER),
    ("{doi}", "{doi}", "now() + interval '1 day'", True),
    ("{doi}", "{doi}", "now() - interval '1 day'", False),  # the link was retracted
])
def test_both_scripts_agree_on_what_an_intra_source_claim_is(world, paper, cited, link, intra):
    claim = world.intra_claim(paper, cited, link)
    row = world.bba(claim, world.frame(), strength=0.85)
    world.bba(world.intra_claim(), world.frame(), strength=0.85)  # the run has work
    ok(world.discount()[0])
    ok(world.run("backfill_locality_tag.py", "--execute"))
    assert world.get(row) == pytest.approx(0.255 if intra else 0.85)
    assert world.get(row, "locality_tag") == ("intra" if intra else "cross")


def test_discount_skips_a_retracted_row_and_finishes(world):
    frame = world.frame()
    live_claim = world.intra_claim()
    live = world.bba(live_claim, frame, strength=0.85)
    gone_claim = world.intra_claim()
    gone = world.bba(gone_claim, frame, strength=0.85, retracted=True)
    proc, listed = world.discount()
    assert "retracted BBAs" in ok(proc)
    assert world.get(live) == pytest.approx(0.255)
    assert world.get(gone) == pytest.approx(0.85)
    assert live_claim in listed.read_text() and gone_claim not in listed.read_text()


def test_discount_commits_nothing_without_the_affected_claims_file(world):
    row = world.bba(world.intra_claim(), world.frame(), strength=0.85)
    earlier = world.tmp_path / "earlier.txt"
    earlier.write_text("an earlier run's claims\n")
    not_a_dir = earlier / "affected.txt"  # its parent is a file: the write fails
    for out in (earlier, not_a_dir):
        assert world.discount(out=out)[0].returncode != 0
        assert world.get(row) == pytest.approx(0.85), out
    assert earlier.read_text() == "an earlier run's claims\n"


def test_a_failed_affected_claims_write_leaves_no_file_behind(tmp_path, monkeypatch):
    out = tmp_path / "affected.txt"

    def disk_full(_fd):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(discount.os, "fsync", disk_full)
    with pytest.raises(OSError):
        discount.write_affected_claims(out, ["a-claim"])
    assert list(tmp_path.iterdir()) == []
    monkeypatch.undo()
    discount.write_affected_claims(out, ["a-claim"])
    with pytest.raises(FileExistsError):
        discount.write_affected_claims(out, ["another"])
    assert out.read_text().endswith("\na-claim\n") and list(tmp_path.iterdir()) == [out]


# --- the two locality_tag scripts --------------------------------------------


def test_locality_tag_skips_retracted_rows_and_finishes(world):
    frame, intra, cross = world.frame(), world.intra_claim(), world.claim()
    world.evidence(cross)
    live = [world.bba(c, frame) for c in (intra, cross)]
    frame2 = world.frame()
    gone = [world.bba(c, frame2, retracted=True) for c in (intra, cross)]
    out = ok(world.run("backfill_locality_tag.py", "--execute"))
    assert int(re.search(r"retracted rows skipped .*: (\d+)", out)[1]) >= 2
    assert [world.get(r, "locality_tag") for r in live] == ["intra", "cross"]
    assert [world.get(r, "locality_tag") for r in gone] == ["unknown", "unknown"]


def test_locality_tag_dry_run_counts_what_a_run_would_write(world):
    frame, intra, cross = world.frame(), world.intra_claim(), world.claim()
    world.evidence(cross)

    def would_write():
        out = ok(world.run("backfill_locality_tag.py"))
        return [int(re.search(rf"would set (\d+) rows to '{t}'", out)[1])
                for t in ("intra", "cross")]

    before = would_write()
    live = [world.bba(c, frame) for c in (intra, cross)]
    frame2 = world.frame()
    for c in (intra, cross):
        world.bba(c, frame2, retracted=True)
    assert would_write() == [n + 1 for n in before]
    assert [world.get(r, "locality_tag") for r in live] == ["unknown", "unknown"]


def test_vocab_migration_skips_retracted_rows_and_finishes(world):
    frame = world.frame()
    live = world.bba(world.claim(), frame, tag="intra", etype="supports")
    gone = world.bba(world.claim(), frame, tag="intra", etype="supports", retracted=True)
    out = ok(world.run("phase2_locality_tag_vocab_migration.py", "--execute"))
    assert "retracted rows" in out
    assert (world.get(live, "locality_tag"), world.get(live, "evidence_type")) == (
        "intra_self_cite", "derived_support")
    # The guard does not cover evidence_type, so an unfiltered UPDATE of it
    # would change this row without any error.
    assert (world.get(gone, "locality_tag"), world.get(gone, "evidence_type")) == (
        "intra", "supports")


# --- migrate_provenance_bba.py -----------------------------------------------


def test_provenance_batches_are_not_filled_by_pairs_that_write_nothing(world):
    frame = world.frame()
    # Ids that sort first in the whole table: vacuous pairs ahead of real ones.
    tail = uuid.uuid4().hex[20:]
    ids = [f"00000000-0000-4000-8000-{n:04x}{tail[:8]}" for n in range(4)]
    world.claim(0.5, ids[0])
    world.claim(0.5, ids[1])
    world.claim(0.8, ids[2])
    world.claim(0.2, ids[3])
    args = argparse.Namespace(
        frame_ids=[frame], default_hypothesis_index=0, limit=1, offset=0, execute=True,
        source_agent_id=world.agent, perspective_id=None, source_strength=0.7,
        evidence_type="textbook_assertion",
    )
    conn = db_roles.connect_script(TEST_DSN)
    try:
        cur = conn.cursor(cursor_factory=RealDictCursor)
        for expected in ids[2:]:
            with open(world.tmp_path / f"{expected}.jsonl", "w+", encoding="utf-8") as manifest:
                assert mpb.migrate(cur, args, manifest) == 1
                manifest.seek(0)
                assert json.loads(manifest.read())["claim_id"] == expected
            conn.commit()
    finally:
        conn.close()


def test_provenance_refuses_a_second_writing_run(world, tmp_path):
    ids = ["--frame-ids", world.frame(), "--perspective-id", world.agent,
           "--source-agent-id", world.agent, "--limit", "1"]
    write = [*ids, "--execute", "--manifest", tmp_path / "m.jsonl"]
    with world.cur.connection.cursor() as cur:
        cur.execute("SELECT pg_advisory_lock(hashtext('migrate_provenance_bba'))")
        try:
            blocked = world.run("migrate_provenance_bba.py", *write)
            dry = world.run("migrate_provenance_bba.py", *ids)
        finally:
            cur.execute("SELECT pg_advisory_unlock(hashtext('migrate_provenance_bba'))")
    free = world.run("migrate_provenance_bba.py", *write)
    refusal = "another migrate_provenance_bba.py --execute is running"
    assert blocked.returncode == 1 and refusal in blocked.stderr, blocked.stderr
    # Both go on to the next check: the perspective does not exist.
    assert refusal not in dry.stderr + free.stderr and free.returncode != 0
    assert "perspective" in free.stdout + free.stderr

#!/usr/bin/env python3
"""Compose intra-source locality factor onto historical `mass_functions.source_strength`.

Multiplies the stored per-BBA reliability by the calibrated
`intra_evidence_locality_factor` (from the calibration file; 0.3 in the repo's) for
BBAs whose claim has at least one intra-source evidence row.

There is NO undo: the old value is not stored anywhere. Do a dry run first
(the default), and take a backup before `--execute`.

Which rows (`ROW_CLASS_SQL`): only rows labelled `combination_method =
'auto_wire'`, in every scope. A strength says the locality discount is still to
be applied only if every writer of its label leaves locality out. That can be
shown for the evidence auto-wire (crates/epigraph-service/src/ds_auto.rs): it
stores the weight of the evidence or, in older rows, the writer's confidence,
and never the locality factor. Every other label is skipped and counted per
label:
  truth_value_seed   1.0 on purpose, so the seed's BetP stays the claim's
                     truth_value.
  discount           more than one writer; the label does not tell them apart.
  edge_factor        the label does not show whether the discount is still to
                     be applied.
  auto_cdst, propagated_from_parent, propagated_from_neighbor
                     no code in this repo writes them, so what their strength
                     means cannot be shown.
  no label, or any other label
                     nothing says who wrote the row.
A row whose `evidence_type` the calibration knows gets its weight and locality
from that type and `locality_tag` at the fold, whatever its stored strength is
(`edge_factor.rs::global_source_strength`); an untyped or `class_weight_baked`
row's stored strength is the one it reads.

Mirrors: the engine's locality-factor resolution, `edge_intra_locality_factor`
in crates/epigraph-engine/src/edge_factor.rs (the frame's
`intra_evidence_locality_factor` property, else the calibration's global
`evidence_locality.intra_evidence_locality_factor`).

Calibration file: `--calibration` if given, else `$CALIBRATION_PATH` when set
(the file the engine serves; an unreadable one is refused), else the repo-root
calibration.toml (the copy the engine embeds). The run prints which one it used.

Composition (does NOT replace):
    source_strength_new = source_strength_old * intra_evidence_locality_factor

So a logical/intra BBA at 0.85 lands at 0.85 * 0.3 = 0.255 (close to the
single-value 0.25 the original #185 script REPLACED with), but an
empirical/intra BBA at 1.0 lands at 0.30 — preserving the evidence-type
ordering. Cross-source BBAs are left untouched.

Per-frame override: `frames.properties->>'intra_evidence_locality_factor'`,
if set, takes precedence over the calibration.toml global default for BBAs
on that frame (migration 044), so the backfill applies the same locality
model new edge writes use. Operators set per-frame overrides via
FrameRepository::set_property or directly:
    UPDATE frames SET properties = properties ||
      jsonb_build_object('intra_evidence_locality_factor', 0.5)
     WHERE name = 'research_validity';

Schema bridge:
  mass_functions.claim_id -> evidence.claim_id
  evidence.properties->>'doi' = (paper that asserts mass_functions.claim_id)
  over `asserts` edges in force, DOIs compared by `intra_source.doi_key_sql`

Heuristic: the script discounts every BBA on a claim that has ≥1 intra-source
evidence row (by doi match). It cannot tell which BBAs derived from which
evidence row, so claims with MIXED intra+cross evidence over-discount the
cross-derived BBAs. The long-term fix is per-BBA provenance (e.g.
`mass_functions.evidence_id` FK); this script is the pragmatic step until
that lands.

Usage:
    # Dry run — preview, no writes:
    python3 scripts/backfill_intra_source_evidence_discount.py

    # Commit — UPDATE the BBAs AND write affected claim_ids to a file:
    python3 scripts/backfill_intra_source_evidence_discount.py --execute

    # Refresh the cached BetP on the affected claims (the
    # `claims.{belief, plausibility, pignistic_prob, ...}` scalars), unless the
    # scheduled drain of the belief recompute queue does it (below). A writing
    # run names its disk gate and checks its belief modes against the API's
    # /health (EPIGRAPH_API_URL); see docs/deploy.md:
    DATABASE_URL=... EPIGRAPH_API_URL=... epigraph-recompute-belief \\
        --input /tmp/locality-backfill-affected-claims.txt \\
        --disk-path <database data volume> \\
        (--disk-check-cmd <backup check> | --no-backup-check) \\
        [--snapshot <wave file>]

The default is `--scope 0.85`. Pass another tier or `--scope all` to widen.
`--scope 0.3` writes nothing while the global factor is 0.3: 1.0 * 0.3 = 0.3, so
each such row may already be discounted (next paragraph). It can write only
under a calibration, or on frames, where no tier * factor is 0.3.

Idempotency: a discounted strength can itself be a tier value (1.0 * 0.3 = 0.3
and 0.6 * 0.5 = 0.3), and the row stores no marker saying it was discounted. So
a row whose strength equals tier * factor, for any known tier and either the
frame's factor or the global one, is NOT multiplied: it may already carry the
discount. The run counts these rows as "may already be discounted"; an
undiscounted row that happens to sit at such a value is left alone with them.
Limit: this knows only the factors in force now. If a factor was changed since
an earlier run, a value that run produced may look undiscounted.

Factors: a global factor outside [0, 1] is refused, and so is a run whose rows
sit on a frame with such an override (it would grow the strength again on every
run). A factor of exactly 1 changes nothing, so its rows are skipped.

Retracted rows are skipped and counted: they are kept for audit, and migration
184 refuses a rewrite of their strength.

The affected-claims file is written in full under a temporary name and renamed
before the UPDATE commits, and an existing file is refused: it may be an earlier
run's list that was never recomputed.

Cached beliefs: migration 386's trigger queues every claim whose BBA this
UPDATE rewrites. Where the belief recompute queue drain is scheduled
(docs/deploy.md), it refolds them and the command above is not needed. A large
run puts all its claims on that queue at once.

Why is the recompute a separate step?

The UPDATE landed on ``mass_functions.source_strength`` is one transaction
— atomic, fast, easy to reason about. The cached BetP on each affected
claim, on the other hand, requires fetching all BBAs on every (claim,
frame) pair, applying the new discount, combining via Dempster's rule,
and writing back. That's per-claim and per-frame, slow, and naturally
idempotent (re-running just re-derives the same combined values).
Coupling these two operations behind a single ``--execute`` flag bound them to the same transaction's
success/failure semantics and locked the operator into one strategy
(synchronous HTTP per-claim). An earlier version of this script tried
that and hit two bugs at once: wrong URL, AND the only available HTTP
route is a global obstruction-resolver that doesn't recompute the bulk
of an affected population. PR #195 introduced ``epigraph-recompute-belief``
as the canonical per-claim, per-frame recompute path; this script's job
is now just to emit the claim list for it to consume.
"""

from __future__ import annotations

import argparse
import errno
import os
import sys
from collections import Counter
from pathlib import Path
from typing import NamedTuple

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - fallback for older interpreters
    import tomli as tomllib  # type: ignore[import-not-found,no-redef]

import psycopg2

from calibration_source import resolve_calibration
from intra_source import intra_exists_sql
from maintenance_dsn import (
    maintenance_dsn,
    require_maintenance_session,
    warn_unless_maintenance_session,
)


DEFAULT_CALIBRATION = Path(__file__).resolve().parent.parent / "calibration.toml"

# Scope flag maps to a tier filter on `mf.source_strength`. `all` means
# "every BBA at a known uncomposed tier value". A composed value (tier * factor)
# can also be in this set; see `MAYBE_DISCOUNTED_SQL`.
KNOWN_TIERS = (
    1.0, 0.99, 0.98, 0.97, 0.96, 0.95, 0.93, 0.92, 0.9, 0.85, 0.8, 0.75, 0.6, 0.5, 0.3,
)
SCOPE_TIERS: dict[str, tuple[float, ...] | None] = {
    "1.0": (1.0,),
    "0.85": (0.85,),
    "0.75": (0.75,),
    "0.6": (0.6,),
    "0.5": (0.5,),
    "0.3": (0.3,),
    "all": KNOWN_TIERS,
}


def load_intra_factor(calibration_path: Path) -> float:
    with calibration_path.open("rb") as fh:
        cfg = tomllib.load(fh)
    locality = cfg["evidence_locality"]
    # Accept either the new key or, transitionally, the old one. The script
    # itself only uses the new key going forward.
    if "intra_evidence_locality_factor" in locality:
        factor = float(locality["intra_evidence_locality_factor"])
        if not 0 <= factor <= 1:
            sys.exit(
                f"intra_evidence_locality_factor = {factor} in {calibration_path} "
                "is not a discount: it must be between 0 and 1"
            )
        return factor
    raise KeyError(
        "evidence_locality.intra_evidence_locality_factor missing from "
        f"{calibration_path}. Did the calibration shape change?"
    )


def in_clause(values: tuple[float, ...]) -> str:
    """Render a SQL `IN (...)` list from a tuple of floats."""
    return "(" + ", ".join(f"{v}" for v in values) + ")"


# Numeric-literal regex for parsing per-frame property values. Mirrors the
# Rust `f64::parse` behaviour the engine uses, so the SQL and the engine
# agree on which property values are "valid" overrides. Not matched: `inf` and
# `nan`, which Rust parses and no strength can be multiplied by.
_FACTOR_REGEX = r"^[+-]?([0-9]+[.]?[0-9]*|[.][0-9]+)([eE][+-]?[0-9]+)?$"

# Two strengths closer than this are the same value.
_STRENGTH_TOLERANCE = 1e-9


# The factor for BBA `mf` on frame `f`: the frame's override when it is a
# number, else the global default, bound as `intra_factor`.
FACTOR_SQL = (
    "(CASE WHEN f.properties ? 'intra_evidence_locality_factor' "
    f"AND (f.properties->>'intra_evidence_locality_factor') ~ '{_FACTOR_REGEX}' "
    "THEN (f.properties->>'intra_evidence_locality_factor')::float8 "
    "ELSE %(intra_factor)s::float8 END)"
)

# `mf.source_strength` is a value this discount produces: tier * factor for a
# known tier and a factor below 1. Both the frame's factor and the global one
# count, because an earlier run may have applied the global one to a frame that
# has an override now.
MAYBE_DISCOUNTED_SQL = (
    "EXISTS (SELECT 1 "
    f"FROM (VALUES {', '.join(f'({t})' for t in KNOWN_TIERS)}) AS t(tier), "
    f"(VALUES ({FACTOR_SQL}), (%(intra_factor)s::float8)) AS k(factor) "
    "WHERE k.factor < 1 "
    f"AND abs(t.tier::float8 * k.factor - mf.source_strength) < {_STRENGTH_TOLERANCE})"
)

# The labels whose every writer stores a strength without the locality factor (see the
# module docstring). Add one only with its writers as the proof.
UNDISCOUNTED_LABELS = ("auto_wire",)

# What a run does with BBA `mf`: writes only 'discount'. The preview and the
# UPDATE read this one expression, so the preview is what is written.
ROW_CLASS_SQL = f"""CASE
        WHEN mf.retracted_at IS NOT NULL THEN 'retracted'
        WHEN mf.combination_method IS NULL
          OR mf.combination_method NOT IN ({", ".join(f"'{m}'" for m in UNDISCOUNTED_LABELS)})
          THEN 'label'
        WHEN NOT {FACTOR_SQL} BETWEEN 0 AND 1 THEN 'bad_factor'
        WHEN {FACTOR_SQL} = 1 THEN 'factor_one'
        WHEN {MAYBE_DISCOUNTED_SQL} THEN 'maybe_discounted'
        ELSE 'discount'
    END"""


class Candidate(NamedTuple):
    """One in-scope intra-source BBA; `row_class` is `ROW_CLASS_SQL`'s."""

    claim_id: str
    strength: float
    factor: float
    row_class: str
    label: str
    frame_id: str


def fetch_candidates(
    conn, scope_tiers: tuple[float, ...], intra_factor: float
) -> list[Candidate]:
    """Every intra-source BBA whose strength is in `scope_tiers`, skipped or not."""
    with conn.cursor() as cur:
        cur.execute(
            f"""
            SELECT mf.claim_id::text, mf.source_strength, {FACTOR_SQL}, {ROW_CLASS_SQL},
                   COALESCE(mf.combination_method, '<no label>'), mf.frame_id::text
              FROM mass_functions mf
              JOIN frames f ON f.id = mf.frame_id
             WHERE mf.source_strength IN {in_clause(scope_tiers)}
               AND {intra_exists_sql("%%")}
            """,
            {"intra_factor": intra_factor},
        )
        return [Candidate(*row) for row in cur.fetchall()]


def print_skipped(rows: list[Candidate]) -> None:
    """Count the rows a run leaves alone, and why."""
    counts = Counter(r.row_class for r in rows)
    if counts["retracted"]:
        print(f"  skipped {counts['retracted']} retracted BBAs (kept for audit, never rewritten)")
    if counts["label"]:
        print(
            f"  skipped {counts['label']} BBAs whose label does not show whether the "
            "discount is still to be applied:"
        )
        for label, n in Counter(r.label for r in rows if r.row_class == "label").most_common():
            print(f"    {label:<30} {n:>10}")
    if counts["factor_one"]:
        print(f"  skipped {counts['factor_one']} BBAs whose factor is 1 (nothing to apply)")
    if counts["maybe_discounted"]:
        print(
            f"  skipped {counts['maybe_discounted']} BBAs that may already be discounted "
            "(strength = tier * factor)"
        )


def count_out_of_scope_candidates(
    conn, scope_tiers: tuple[float, ...], intra_factor: float
) -> tuple[int, int, list[tuple[float, int]]]:
    """Count intra-source candidates at tiers OUTSIDE the current scope.

    Catches the "0 in current scope but lots elsewhere" trap — if an
    operator runs `--scope 0.85` after a prior run discounted that
    tier, the in-scope count is honestly 0 but tiers like 0.75 or 0.5
    may still hold thousands of unprocessed intra-source BBAs.

    Returns ``(total_rows, distinct_claims, [(tier, rows), ...])`` for the
    complementary tier set, leaving out the rows a run would skip. Returns
    empty / zero when current scope is already `all`.
    """
    out_of_scope = tuple(t for t in KNOWN_TIERS if t not in scope_tiers)
    if not out_of_scope:
        return 0, 0, []
    rows = [
        r for r in fetch_candidates(conn, out_of_scope, intra_factor)
        if r.row_class == "discount"
    ]
    by_tier = Counter(r.strength for r in rows)
    return len(rows), len({r.claim_id for r in rows}), by_tier.most_common()


def report_out_of_scope(
    scope_tiers: tuple[float, ...], conn, intra_factor: float
) -> None:
    """Print a footer showing intra-source candidates at OTHER tiers, if any.

    Always runs (except when scope is already `all`) — the goal is to
    prevent a "0 in scope = nothing to do" misread of the dry-run.
    """
    if set(scope_tiers) >= set(KNOWN_TIERS):
        return
    n_rows, n_claims, breakdown = count_out_of_scope_candidates(
        conn, scope_tiers, intra_factor
    )
    if n_rows == 0:
        return
    print()
    print(
        f"FYI: {n_rows} additional intra-source candidates across "
        f"{n_claims} claims sit at OTHER tiers (not in --scope {scope_tiers}):"
    )
    print(f"  {'tier':>9} {'rows':>10}")
    for tier, rows in breakdown:
        print(f"  {tier:>9.4f} {rows:>10}")
    print(
        "Run with --scope all (or specific tiers) to include them; current scope "
        "is honest but partial."
    )


def preview_distribution(
    conn, scope_tiers: tuple[float, ...], intra_factor: float
) -> tuple[int, dict[str, float]]:
    """Show what would be written, grouped by (source_strength, effective_factor).

    Returns the number of rows, and the factor of each frame that makes the run
    refuse because it is outside [0, 1].

    The effective_factor varies when frames carry a per-frame
    `intra_evidence_locality_factor` override. Reporting both columns
    surfaces those overrides explicitly instead of hiding them inside a
    single "post" number that conflates frame-level differences.
    """
    candidates = fetch_candidates(conn, scope_tiers, intra_factor)
    rows = [r for r in candidates if r.row_class == "discount"]
    n_rows = len(rows)
    n_claims = len({r.claim_id for r in rows})

    print(f"matched {n_rows} BBAs across {n_claims} target claims in --scope")
    print_skipped(candidates)

    if n_rows > 0:
        # Group by (source_strength, effective_factor) so per-frame
        # overrides show up as distinct buckets.
        by_bucket = Counter((r.strength, r.factor) for r in rows)

        print(f"{'pre':>9} {'factor':>9} {'post':>9} {'rows':>10}")
        print("-" * 42)
        for (tier, factor) in sorted(by_bucket.keys(), reverse=True):
            post = tier * factor
            marker = " *" if abs(factor - intra_factor) > 1e-9 else ""
            print(
                f"{tier:>9.4f} {factor:>9.4f} {post:>9.4f} "
                f"{by_bucket[(tier, factor)]:>10}{marker}"
            )
        print("-" * 42)
        print(f"  (global default factor: {intra_factor}; '*' = per-frame override)")

    # Always show what's left outside the current scope — both when the
    # in-scope count is 0 (catch the "looks idempotent, isn't done" trap)
    # and when it's non-zero (catch "this scope is partial, here's the
    # rest").
    report_out_of_scope(scope_tiers, conn, intra_factor)
    return n_rows, {r.frame_id: r.factor for r in candidates if r.row_class == "bad_factor"}


def execute_backfill(
    conn, scope_tiers: tuple[float, ...], intra_factor: float, affected_out: Path
) -> tuple[int, list]:
    """Multiply source_strength by the resolved per-frame factor for in-scope BBAs.

    Effective factor per row = per-frame override if set, else `intra_factor`
    (the global default from calibration.toml). Mirrors the resolution
    order in `edge_factor::wire_evidential_edge_factor`. Only rows of class
    'discount' (`ROW_CLASS_SQL`) are written.

    The affected claim ids are written to `affected_out` BEFORE the commit: if
    that fails the UPDATE is rolled back, so no discount lands without the list
    of claims to recompute.

    Returns (n_rows_updated, sorted_unique_affected_claim_ids).
    """
    sql = f"""
        UPDATE mass_functions mf
           SET source_strength = source_strength * {FACTOR_SQL}
          FROM frames f
         WHERE f.id = mf.frame_id
           AND mf.source_strength IN {in_clause(scope_tiers)}
           AND {ROW_CLASS_SQL} = 'discount'
           AND {intra_exists_sql("%%")}
         RETURNING mf.claim_id;
    """
    with conn.cursor() as cur:
        cur.execute(sql, {"intra_factor": intra_factor})
        claim_ids = [row[0] for row in cur.fetchall()]
    n_rows = len(claim_ids)
    affected = sorted(set(claim_ids))
    try:
        write_affected_claims(affected_out, affected)
    except OSError:
        conn.rollback()
        raise
    conn.commit()
    return n_rows, affected


def write_affected_claims(path: Path, claim_ids: list) -> None:
    """Persist the affected claim_ids to a file, one UUID per line.

    Consumed by `epigraph-recompute-belief --input <path>` to refresh
    the cached `claims.{belief, plausibility, pignistic_prob, ...}`
    that this script's UPDATE invalidates. Refuses an existing file. Written
    under a temporary name first, so a failed write leaves nothing at `path`
    for the next run to be refused over.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(f".{path.name}.{os.getpid()}.partial")
    try:
        with partial.open("x") as f:
            f.write("# affected claim_ids from backfill_intra_source_evidence_discount.py\n")
            f.write(f"# {len(claim_ids)} unique claims\n")
            for cid in claim_ids:
                f.write(f"{cid}\n")
            f.flush()
            os.fsync(f.fileno())
        try:
            os.link(partial, path)  # a rename that fails on an existing `path`
        except OSError as e:
            if e.errno in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS):
                raise OSError(
                    e.errno,
                    "its file system does not support hard links; name a file on one "
                    "that does with --affected-claims-out",
                ) from e
            raise
    finally:
        partial.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__.split("\n", 1)[0],
        epilog="There is no undo: do a dry run first (the default), without --execute.",
    )
    parser.add_argument(
        "--database-url",
        default=None,
    )
    parser.add_argument(
        "--calibration",
        type=Path,
        default=None,
        help=(
            "Path to calibration.toml (default: $CALIBRATION_PATH when set, "
            f"else {DEFAULT_CALIBRATION})"
        ),
    )
    parser.add_argument(
        "--scope",
        choices=sorted(SCOPE_TIERS.keys()),
        default="0.85",
        help=(
            "Tier of source_strength to target. Default 0.85. 0.3 writes nothing while "
            "the global factor is 0.3: such a row may already be 1.0 * 0.3."
        ),
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help=(
            "Write the multiplication and persist affected claim_ids. It cannot be "
            "undone. Otherwise dry-run."
        ),
    )
    parser.add_argument(
        "--affected-claims-out",
        type=Path,
        default=Path("/tmp/locality-backfill-affected-claims.txt"),
        help=(
            "Where to write the list of affected claim_ids on --execute; a file "
            "that already exists is refused, and its file system must support hard links. "
            "Feed this file to `epigraph-recompute-belief --input <path>` "
            "(plus its disk-gate flags) to refresh the cached BetP on the "
            "affected claims."
        ),
    )
    args = parser.parse_args()
    # No built-in default (backlog 62bdae04): with no flag and no
    # environment, maintenance_dsn() refuses instead of reaching a live database.
    args.database_url = args.database_url or maintenance_dsn()

    calibration, source = resolve_calibration(args.calibration, DEFAULT_CALIBRATION)
    print(f"calibration: {source}")
    intra_factor = load_intra_factor(calibration)
    scope_tiers = SCOPE_TIERS[args.scope]
    assert scope_tiers is not None
    print(f"intra_evidence_locality_factor = {intra_factor}")
    print(f"scope = {args.scope} (tier filter: source_strength IN {in_clause(scope_tiers)})")
    print()

    if args.execute and args.affected_claims_out.exists():
        print(
            f"ERROR: {args.affected_claims_out} already exists. It may list claims an earlier "
            "run changed and nobody recomputed; move it or pass another "
            "--affected-claims-out.",
            file=sys.stderr,
        )
        return 1

    conn = psycopg2.connect(args.database_url)
    conn.autocommit = False
    if args.execute:
        require_maintenance_session(conn)
    else:
        warn_unless_maintenance_session(conn)

    n_rows, bad_factors = preview_distribution(conn, scope_tiers, intra_factor)
    if bad_factors:
        conn.close()
        print(
            "REFUSED: nothing was written. These frames' intra_evidence_locality_factor "
            "is not between 0 and 1: "
            + ", ".join(f"{frame} = {factor}" for frame, factor in sorted(bad_factors.items())),
            file=sys.stderr,
        )
        return 1

    if n_rows == 0:
        print()
        print("nothing to do in --scope (see FYI above for other tiers, if any)")
        conn.close()
        return 0

    if not args.execute:
        print()
        print("DRY-RUN — pass --execute to commit.")
        conn.close()
        return 0

    print()
    print("executing UPDATE (source_strength * the factor shown per row above)...")
    try:
        written, claim_ids = execute_backfill(
            conn, scope_tiers, intra_factor, args.affected_claims_out
        )
    except OSError as e:
        conn.close()
        print(
            f"ERROR: nothing was changed. Could not write {args.affected_claims_out}: {e}",
            file=sys.stderr,
        )
        return 1
    print(f"  updated {written} BBAs across {len(claim_ids)} claims")
    conn.close()

    print()
    print(f"affected claim_ids → {args.affected_claims_out}")
    print()
    print("Next: nothing, where the belief recompute queue drain is scheduled")
    print("(docs/deploy.md): these claims are on its queue. Otherwise refresh their")
    print("cached BetP:")
    print(
        "    DATABASE_URL=... EPIGRAPH_API_URL=... epigraph-recompute-belief "
        f"--input {args.affected_claims_out} --disk-path <database data volume> "
        "(--disk-check-cmd <backup check> | --no-backup-check) [--snapshot <wave file>]"
    )
    print(
        "Until one of the two has run, `claims.{belief, plausibility, pignistic_prob}` for "
        "these claims will reflect the PRE-discount BBA values; the BBA layer "
        "is already consistent."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

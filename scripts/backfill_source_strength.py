#!/usr/bin/env python3
"""Backfill `mass_functions.source_strength` for legacy NULL rows.

Rows the evidence auto-wire stored before `source_strength` existed carry
NULL. The engine reads an untyped NULL row at the unknown-type weight
(`edge_factor.rs::global_source_strength`, 0.5 in the shipped calibration), not
at its evidence's weight; this backfill gives those rows that weight.

NULL is also stored ON PURPOSE, so a NULL alone does not make a row legacy:
  - MCP `submit_ds_evidence` always stores NULL: a typed row's weight is read
    from its type at the fold, and an untyped row's masses already carry the
    caller's `reliability`;
  - a `class_weight_baked` row (migration 412) already carries its weight.

So every NULL row falls in exactly one class (`CLASS_SQL`):
  legacy       untyped, not baked, `combination_method = 'auto_wire'`. Only the
               auto-wire writes that label, and it stores a strength whenever
               the column exists, so its NULL predates the column. Written.
  typed        `evidence_type` is set. Left NULL.
  baked        `class_weight_baked`. Left NULL.
  retracted    kept for audit; migration 184 refuses a rewrite. Left NULL.
  undecidable  anything else: an old row and a deliberate NULL look the same.
               `--execute` lists these, writes NOTHING and exits 3.
               `--undecidable-out PATH` writes every one of their ids.

Policy for the legacy rows:
  - ≥1 evidence row on the claim: the highest evidence-type weight
    (best-evidence wins) using the calibration map + DB-vocab aliases.
  - no evidence row on the claim: the conversational / agent-only tier (0.3).

Mirrors: the engine's evidence-type weight lookup,
`CalibrationConfig::get_evidence_type_weight` in
crates/epigraph-engine/src/calibration.rs (a canonical
`[evidence_type_weights]` key, else an `[evidence_type_aliases]` alias of one).
The DB-vocab fallback table below is this script's own addition.

Calibration file: `--calibration` if given, else `$CALIBRATION_PATH` when set
(the file the engine serves; an unreadable one is refused), else the repo-root
calibration.toml (the copy the engine embeds). The run prints which one it used.

Usage:
    python3 scripts/backfill_source_strength.py            # dry run
    python3 scripts/backfill_source_strength.py --execute  # commit

After --execute, run reconcile_sheaf (or wait for the next nightly
graph-integrity task) to re-aggregate beliefs against the new discount
weights.
"""

from __future__ import annotations

import argparse
import sys
import tomllib
from pathlib import Path

import psycopg2

from calibration_source import resolve_calibration
from maintenance_dsn import (
    maintenance_dsn,
    require_maintenance_session,
    warn_unless_maintenance_session,
)

DEFAULT_CALIBRATION = Path(__file__).resolve().parent.parent / "calibration.toml"
AGENT_ONLY_TIER_KEY = "conversational"  # claims with no evidence rows
UNKNOWN_TYPE_DEFAULT = 0.5

# The class of a NULL-strength row `m` (see the module docstring). Every count
# and both UPDATEs read this one expression, so the preview is what is written.
CLASS_SQL = """CASE
        WHEN m.retracted_at IS NOT NULL THEN 'retracted'
        WHEN m.class_weight_baked THEN 'baked'
        WHEN m.evidence_type IS NOT NULL THEN 'typed'
        WHEN m.combination_method = 'auto_wire' THEN 'legacy'
        ELSE 'undecidable'
    END"""
LEGACY = f"m.source_strength IS NULL AND {CLASS_SQL} = 'legacy'"
UNDECIDABLE = f"m.source_strength IS NULL AND {CLASS_SQL} = 'undecidable'"

# How many undecidable rows the terminal shows; --undecidable-out has them all.
UNDECIDABLE_SHOWN = 20
EXIT_UNDECIDABLE = 3


# DB-vocab fallback: applied if calibration.toml predates PR #75 and lacks
# the [evidence_type_aliases] section. Once #75 lands, the TOML alias values
# take precedence (these defaults still match by construction).
DB_VOCAB_FALLBACK: dict[str, str] = {
    "observation": "empirical",
    "computation": "statistical",
    "document": "logical",
    "reference": "logical",
    "testimony": "testimonial",
}


def load_weight_map(calibration_path: Path) -> dict[str, float]:
    """Resolve canonical + alias evidence-type names to weights, lowercased."""
    with calibration_path.open("rb") as fh:
        cfg = tomllib.load(fh)
    canonical = {k.lower(): float(v) for k, v in cfg["evidence_type_weights"].items()}
    aliases = dict(cfg.get("evidence_type_aliases", {}))
    # Apply hardcoded DB-vocab fallback for any alias key the TOML doesn't cover.
    for alias, target in DB_VOCAB_FALLBACK.items():
        aliases.setdefault(alias, target)

    merged: dict[str, float] = dict(canonical)
    for alias, target in aliases.items():
        target_key = target.lower()
        if target_key in canonical:
            merged[alias.lower()] = canonical[target_key]
    return merged


def build_case_expression(weight_map: dict[str, float]) -> str:
    """SQL CASE expression mapping evidence_type → weight."""
    arms = "\n        ".join(
        f"WHEN lower(evidence_type) = '{k}' THEN {v:.4f}"
        for k, v in sorted(weight_map.items())
    )
    return f"""CASE
        {arms}
        ELSE {UNKNOWN_TYPE_DEFAULT}
    END"""


def class_counts(cur) -> dict[str, int]:
    """How many NULL-strength rows fall in each class of `CLASS_SQL`."""
    cur.execute(
        f"SELECT {CLASS_SQL}, COUNT(*) FROM mass_functions m "
        "WHERE m.source_strength IS NULL GROUP BY 1"
    )
    counts = dict.fromkeys(("legacy", "typed", "baked", "retracted", "undecidable"), 0)
    counts.update(cur.fetchall())
    return counts


def undecidable_rows(cur) -> list[tuple]:
    """(id, claim_id, combination_method) of every row no rule can classify."""
    cur.execute(
        "SELECT m.id::text, m.claim_id::text, COALESCE(m.combination_method, '<null>') "
        f"FROM mass_functions m WHERE {UNDECIDABLE} ORDER BY m.created_at, m.id"
    )
    return cur.fetchall()


def report_undecidable(rows: list[tuple], out: Path | None) -> None:
    """List the rows whose NULL may be deliberate (all of them in `out`)."""
    print(f"{len(rows)} NULL rows may be deliberate or old; nothing on the row tells which:")
    print("  mass_function_id  claim_id  combination_method")
    for row in rows[:UNDECIDABLE_SHOWN]:
        print("  " + "  ".join(row))
    if out is not None:
        out.write_text("".join("\t".join(row) + "\n" for row in rows), encoding="utf-8")
        print(f"  all {len(rows)} written to {out}")
    elif len(rows) > UNDECIDABLE_SHOWN:
        print(
            f"  ... and {len(rows) - UNDECIDABLE_SHOWN} more "
            "(--undecidable-out PATH writes them all)"
        )


def preview_distribution(cur, weight_map: dict[str, float], agent_only_weight: float) -> None:
    """Print the distribution of resolved source_strength values without writing."""
    case_expr = build_case_expression(weight_map)
    cur.execute(
        f"""
        WITH null_rows AS (
            SELECT m.id AS mf_id, m.claim_id
              FROM mass_functions m
             WHERE {LEGACY}
        ),
        per_claim AS (
            SELECT n.mf_id,
                   MAX({case_expr}) AS best_weight
              FROM null_rows n
              JOIN evidence e ON e.claim_id = n.claim_id
          GROUP BY n.mf_id
        )
        SELECT 'with-evidence (max-weight derivation)' AS bucket,
               COALESCE(best_weight, %s) AS resolved_strength,
               COUNT(*) AS n_rows
          FROM per_claim
      GROUP BY 2
        UNION ALL
        SELECT 'agent-only (no evidence rows on claim)' AS bucket,
               %s AS resolved_strength,
               COUNT(*) AS n_rows
          FROM null_rows n
         WHERE NOT EXISTS (SELECT 1 FROM evidence e WHERE e.claim_id = n.claim_id)
      GROUP BY 2
      ORDER BY 1, 2 DESC
        """,
        (agent_only_weight, agent_only_weight),
    )
    print(f"{'bucket':<45} {'strength':>9} {'rows':>10}")
    print("-" * 67)
    total = 0
    for bucket, strength, n in cur.fetchall():
        print(f"{bucket:<45} {strength:>9.4f} {n:>10}")
        total += n
    print("-" * 67)
    print(f"{'total':<45} {'':>9} {total:>10}")


def execute_backfill(
    conn, weight_map: dict[str, float], agent_only_weight: float
) -> tuple[int, int]:
    """Write the resolved source_strength values. Returns (with_ev, agent_only)."""
    case_expr = build_case_expression(weight_map)
    with conn.cursor() as cur:
        cur.execute(
            f"""
            WITH null_rows AS (
                SELECT m.id AS mf_id, m.claim_id
                  FROM mass_functions m
                 WHERE {LEGACY}
            ),
            per_claim AS (
                SELECT n.mf_id,
                       MAX({case_expr}) AS best_weight
                  FROM null_rows n
                  JOIN evidence e ON e.claim_id = n.claim_id
              GROUP BY n.mf_id
            )
            UPDATE mass_functions m
               SET source_strength = pc.best_weight
              FROM per_claim pc
             WHERE m.id = pc.mf_id
               AND {LEGACY}
            RETURNING m.id
            """
        )
        with_ev = cur.rowcount

        cur.execute(
            f"UPDATE mass_functions m SET source_strength = %s WHERE {LEGACY}",
            (agent_only_weight,),
        )
        agent_only = cur.rowcount
    conn.commit()
    return with_ev, agent_only


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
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
        "--execute",
        action="store_true",
        help="Actually write. Without this flag, the script only previews.",
    )
    parser.add_argument(
        "--undecidable-out",
        type=Path,
        default=None,
        help="Write every undecidable row (id, claim, label; tab-separated) to this file.",
    )
    args = parser.parse_args()
    # No built-in default (backlog 62bdae04): with no flag and no
    # environment, maintenance_dsn() refuses instead of reaching a live database.
    args.database_url = args.database_url or maintenance_dsn()

    calibration, source = resolve_calibration(args.calibration, DEFAULT_CALIBRATION)
    print(f"calibration: {source}")
    weight_map = load_weight_map(calibration)
    agent_only_weight = weight_map.get(AGENT_ONLY_TIER_KEY, 0.3)
    print(f"loaded {len(weight_map)} evidence-type weights from {calibration}")
    print(f"agent-only tier ({AGENT_ONLY_TIER_KEY}) = {agent_only_weight}")
    print()

    conn = psycopg2.connect(args.database_url)
    conn.autocommit = False
    if args.execute:
        require_maintenance_session(conn)
    else:
        warn_unless_maintenance_session(conn)

    with conn.cursor() as cur:
        counts = class_counts(cur)
        undecidable = undecidable_rows(cur)
    print(f"NULL source_strength rows: {sum(counts.values())}")
    for name, n in counts.items():
        print(f"  {name:<12} {n:>10}")
    if undecidable:
        print()
        report_undecidable(undecidable, args.undecidable_out)
        if args.execute:
            conn.close()
            print()
            print("REFUSED: nothing was written, because of the undecidable rows above.")
            return EXIT_UNDECIDABLE
    if counts["legacy"] == 0:
        print("nothing to do.")
        conn.close()
        return 0
    print()

    with conn.cursor() as cur:
        preview_distribution(cur, weight_map, agent_only_weight)

    if not args.execute:
        print()
        if undecidable:
            print("DRY-RUN — --execute would refuse because of the undecidable rows above.")
        else:
            print("DRY-RUN — pass --execute to commit.")
        conn.close()
        return 0

    print()
    print("executing backfill...")
    with_ev, agent_only = execute_backfill(conn, weight_map, agent_only_weight)
    conn.close()
    print(f"  evidence-derived updates:  {with_ev}")
    print(f"  agent-only tier updates:   {agent_only}")
    print(f"  total updated:             {with_ev + agent_only}")
    print()
    print("Next: trigger reconcile_sheaf (or wait for nightly graph-integrity)")
    print("to re-aggregate beliefs.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

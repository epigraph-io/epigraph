#!/usr/bin/env python3
"""Report the `mass_functions` rows whose `source_strength` is NULL. Writes nothing.

This was a backfill. It has no write path any more, because no NULL row can be
shown to need a value. Every NULL row falls in exactly one class (`CLASS_SQL`):

  retracted    kept for audit; migration 184 refuses a rewrite.
  baked        `class_weight_baked` (migration 412): the masses already carry
               the weight.
  typed        `evidence_type` is set: the fold reads the weight from the type.
  undecidable  untyped. The fold reads it at the unknown-type weight
               (`edge_factor.rs::global_source_strength`), and the row does not
               say whether that is right:
                 - `submit_ds_evidence` stores NULL on purpose, with the
                   caller's `reliability` already in the masses;
                 - the evidence auto-wire (`auto_wire`) stored NULL before
                   commit 25c03a4de, and its masses then were
                   confidence * weight, so a strength written now would apply
                   the weight twice.

A strength for an undecidable row has to come from the evidence it was built
from, one row at a time. `--undecidable-out PATH` writes all their ids.

Usage:
    python3 scripts/backfill_source_strength.py
    python3 scripts/backfill_source_strength.py --undecidable-out rows.tsv
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

import psycopg2

from maintenance_dsn import maintenance_dsn, warn_unless_maintenance_session

# The class of a NULL-strength row `m` (see the module docstring).
CLASS_SQL = """CASE
        WHEN m.retracted_at IS NOT NULL THEN 'retracted'
        WHEN m.class_weight_baked THEN 'baked'
        WHEN m.evidence_type IS NOT NULL THEN 'typed'
        ELSE 'undecidable'
    END"""

# How many undecidable rows the terminal shows; --undecidable-out has them all.
UNDECIDABLE_SHOWN = 20


def class_counts(cur) -> dict[str, int]:
    """How many NULL-strength rows fall in each class of `CLASS_SQL`."""
    cur.execute(
        f"SELECT {CLASS_SQL}, COUNT(*) FROM mass_functions m "
        "WHERE m.source_strength IS NULL GROUP BY 1"
    )
    counts = dict.fromkeys(("retracted", "baked", "typed", "undecidable"), 0)
    counts.update(cur.fetchall())
    return counts


def undecidable_rows(cur) -> list[tuple]:
    """(id, claim_id, combination_method) of every row no rule can classify."""
    cur.execute(
        "SELECT m.id::text, m.claim_id::text, COALESCE(m.combination_method, '<no label>') "
        f"FROM mass_functions m WHERE m.source_strength IS NULL AND {CLASS_SQL} = 'undecidable' "
        "ORDER BY m.created_at, m.id"
    )
    return cur.fetchall()


def report_undecidable(rows: list[tuple], out: Path | None) -> None:
    """List the undecidable rows (all of them in `out`)."""
    print("undecidable rows by combination_method:")
    for label, n in Counter(row[2] for row in rows).most_common():
        print(f"  {label:<30} {n:>10}")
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


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__.split("\n", 1)[0],
        epilog="A report only: it never changes the database, so there is nothing to undo.",
    )
    parser.add_argument("--database-url", default=None)
    parser.add_argument(
        "--undecidable-out",
        type=Path,
        default=None,
        help="Write every undecidable row (id, claim, label; tab-separated) to this file.",
    )
    args = parser.parse_args()
    # No built-in default (backlog 62bdae04): with no flag and no
    # environment, maintenance_dsn() refuses instead of reaching a live database.
    conn = psycopg2.connect(args.database_url or maintenance_dsn())
    warn_unless_maintenance_session(conn)
    try:
        with conn.cursor() as cur:
            counts = class_counts(cur)
            undecidable = undecidable_rows(cur)
    finally:
        conn.close()

    print(f"NULL source_strength rows: {sum(counts.values())}")
    for name, n in counts.items():
        print(f"  {name:<12} {n:>10}")
    if undecidable:
        print()
        report_undecidable(undecidable, args.undecidable_out)
    return 0


if __name__ == "__main__":
    sys.exit(main())

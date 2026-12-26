#!/usr/bin/env python3
"""Compare the schema a database HAS with the schema the migrations BUILD.

`_sqlx_migrations` says which versions were recorded, not that every object of
each version exists as its file states it. This reads the catalogs of two
databases and prints every difference:

    SCHEMA_DIFF_TARGET_DSN     the database to check
    SCHEMA_DIFF_REFERENCE_DSN  a throwaway database that `epigraph-migrate`
                               built from empty, from the checkout to deploy

    scripts/schema_diff.py --accepted <file>

Both DSNs come from the environment only (an argument would show in the process
list), and neither they nor a connection error's text is ever printed. Any login
can run it: it reads catalogs, never a row of data, in a read-only transaction.

WHAT IS COMPARED, in schema `public`, without what an extension owns: tables,
views (and their options), row security flags, columns (type with its length or
dimension, NOT NULL, default, identity, generated), enum labels, constraints (and
whether validated), indexes (and whether valid), triggers (and whether enabled),
policies, and functions (body, result, language, SECURITY DEFINER, volatility,
settings). Also the version of each installed extension, in any schema.
A table only one side has is ONE difference; what hangs on it is not listed.
NOT compared: grants, owners, sequences, types other than enums, the order of
columns. `scripts/authority_snapshot.sql` lists grants and owners.

THE ACCEPTED LIST holds lines as this script prints them, four fields separated
by tabs:

    missing|extra|changed <kind> <object> <digest>

`missing`: only the reference has it. `extra`: only the target has it. The
digest covers the definition of each side that has one, so an accepted
difference that changes again is reported again. A `*` in its place accepts any
definition; the run then prints the line to put there instead. Blank lines and
lines that start with `#` are skipped. Keep the list of a real deployment out of this
repository: it names that database's own tables.

EXIT: 0, every difference is on the list; 1, at least one is not; 2, nothing was
compared (usage, connection, or a reference that is not one).
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sys

TARGET_ENV = "SCHEMA_DIFF_TARGET_DSN"
REFERENCE_ENV = "SCHEMA_DIFF_REFERENCE_DSN"

# Relations an extension owns (`deptype = 'e'`) are its version's business.
_RELS = """
    rels AS (
        SELECT r.oid, r.relname, r.relkind, r.relrowsecurity, r.relforcerowsecurity
          FROM pg_class r
         WHERE r.relnamespace = 'public'::regnamespace
           AND NOT EXISTS (SELECT 1 FROM pg_depend d
                            WHERE d.classid = 'pg_class'::regclass
                              AND d.objid = r.oid AND d.deptype = 'e'))
"""

# kind -> SQL returning (table or NULL, object name, definition fields...).
QUERIES = {
    "table": f"""WITH {_RELS}
        SELECT NULL, relname::text, 'table' FROM rels WHERE relkind IN ('r', 'p')""",
    "view": f"""WITH {_RELS}
        SELECT NULL, r.relname::text, r.relkind::text, pg_get_viewdef(r.oid),
               (SELECT array_agg(o ORDER BY o) FROM unnest(c.reloptions) o)
          FROM rels r JOIN pg_class c ON c.oid = r.oid
         WHERE r.relkind IN ('v', 'm')""",
    "enum": """
        SELECT NULL, t.typname::text,
               (SELECT array_agg(e.enumlabel::text ORDER BY e.enumsortorder)
                  FROM pg_enum e WHERE e.enumtypid = t.oid)
          FROM pg_type t
         WHERE t.typtype = 'e' AND t.typnamespace = 'public'::regnamespace
           AND NOT EXISTS (SELECT 1 FROM pg_depend d
                            WHERE d.classid = 'pg_type'::regclass
                              AND d.objid = t.oid AND d.deptype = 'e')""",
    "extension": "SELECT NULL, extname::text, extversion FROM pg_extension",
    "row security": f"""WITH {_RELS}
        SELECT relname::text, relname::text, relrowsecurity, relforcerowsecurity
          FROM rels WHERE relkind IN ('r', 'p')""",
    "column": f"""WITH {_RELS}
        SELECT r.relname::text, a.attname::text, format_type(a.atttypid, a.atttypmod),
               a.attnotnull, a.attidentity::text, a.attgenerated::text,
               pg_get_expr(d.adbin, d.adrelid)
          FROM rels r
          JOIN pg_attribute a ON a.attrelid = r.oid AND a.attnum > 0 AND NOT a.attisdropped
          LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
         WHERE r.relkind IN ('r', 'p')""",
    # 'n' (NOT NULL as a constraint) is new in PostgreSQL 18; the column has it.
    "constraint": f"""WITH {_RELS}
        SELECT r.relname::text, c.conname::text, c.convalidated, pg_get_constraintdef(c.oid)
          FROM rels r JOIN pg_constraint c ON c.conrelid = r.oid
         WHERE c.contype <> 'n'""",
    "index": f"""WITH {_RELS}
        SELECT r.relname::text, i.relname::text, x.indisvalid, pg_get_indexdef(i.oid)
          FROM rels r JOIN pg_index x ON x.indrelid = r.oid
          JOIN pg_class i ON i.oid = x.indexrelid""",
    "trigger": f"""WITH {_RELS}
        SELECT r.relname::text, t.tgname::text, t.tgenabled::text, pg_get_triggerdef(t.oid)
          FROM rels r JOIN pg_trigger t ON t.tgrelid = r.oid
         WHERE NOT t.tgisinternal""",
    "policy": f"""WITH {_RELS}
        SELECT r.relname::text, p.polname::text, p.polpermissive, p.polcmd::text,
               (SELECT array_agg(n ORDER BY n)
                  FROM (SELECT CASE WHEN o = 0 THEN 'public' ELSE pg_get_userbyid(o)::text END
                          FROM unnest(p.polroles) o) x(n)),
               pg_get_expr(p.polqual, p.polrelid), pg_get_expr(p.polwithcheck, p.polrelid)
          FROM rels r JOIN pg_policy p ON p.polrelid = r.oid""",
    "function": """
        SELECT NULL, p.oid::regprocedure::text, p.prokind::text, l.lanname::text,
               pg_get_function_result(p.oid), p.prosecdef, p.provolatile::text, p.proisstrict,
               p.proconfig, p.prosrc, pg_get_function_sqlbody(p.oid)
          FROM pg_proc p JOIN pg_language l ON l.oid = p.prolang
         WHERE p.pronamespace = 'public'::regnamespace
           AND NOT EXISTS (SELECT 1 FROM pg_depend d
                            WHERE d.classid = 'pg_proc'::regclass
                              AND d.objid = p.oid AND d.deptype = 'e')""",
}


class NotCompared(Exception):
    """Nothing was compared; the message is safe to print."""


def digest(*definitions) -> str:
    """12 hex digits over the definitions, `None` apart from the text 'None'."""
    return hashlib.sha256(repr(definitions).encode()).hexdigest()[:12]


def differences(target: dict, reference: dict) -> list[tuple[str, tuple, tuple]]:
    """`(line, target definition, reference definition)` of each difference.

    A side is `{(kind, table or None, name): definition}`. An object of a table
    that only one side has is left to the line of its table.
    """

    def tables(side):
        return {name for kind, _, name in side if kind == "table"}

    one_sided = tables(target) ^ tables(reference)
    out = []
    for key in sorted(target.keys() | reference.keys(), key=lambda k: (k[0], k[1] or "", k[2])):
        kind, table, name = key
        have, want = target.get(key), reference.get(key)
        if have == want or (table is not None and table in one_sided):
            continue
        verdict = "missing" if have is None else "extra" if want is None else "changed"
        shown = name if table is None or kind == "row security" else f"{table}.{name}"
        # One line each, whatever characters a quoted name holds.
        shown = "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in shown)
        out.append((f"{verdict}\t{kind}\t{shown}\t{digest(have, want)}", have, want))
    return out


def parse_accepted(text: str) -> set[str]:
    """The lines of an accepted list; a malformed one is refused."""
    accepted = set()
    for n, line in enumerate(text.splitlines(), 1):
        line = line.rstrip()
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if (
            len(fields) != 4
            or fields[0] not in ("missing", "extra", "changed")
            or fields[1] not in QUERIES
        ):
            raise NotCompared(f"accepted list, line {n}: not a line this script prints")
        accepted.add(line)
    return accepted


def read_side(psycopg2, name: str, dsn: str) -> tuple[tuple, dict]:
    """`(identity of the database, its objects)`, in one read-only snapshot."""
    conn = None
    try:
        # MAINTENANCE-DSN-EXEMPT: reads catalogs only, on the database the
        # caller names (see no_unmaintained_dsn.rs).
        conn = psycopg2.connect(dsn, connect_timeout=10)
        conn.set_session(isolation_level="REPEATABLE READ", readonly=True)
        side = {}
        with conn.cursor() as cur:
            # Deparsed text then names every schema but pg_catalog, on both sides.
            cur.execute("SET LOCAL search_path = pg_catalog")
            cur.execute("SELECT current_database(), pg_postmaster_start_time()::text")
            identity = cur.fetchone()
            for kind, sql in QUERIES.items():
                cur.execute(sql)
                for table, obj, *definition in cur.fetchall():
                    side[(kind, table, obj)] = tuple(definition)
        conn.rollback()
        return identity, side
    except psycopg2.Error as e:
        # The text of a connection error can hold the host, the login and, for a
        # malformed DSN, the DSN itself.
        code = getattr(e, "pgcode", None) or "no SQLSTATE"
        raise NotCompared(f"cannot read the {name}: {type(e).__name__} ({code})") from None
    finally:
        if conn is not None:
            conn.close()


def run(args: argparse.Namespace) -> int:
    try:
        with open(args.accepted, encoding="utf-8") as f:
            accepted = parse_accepted(f.read())
    except (OSError, UnicodeDecodeError) as e:
        raise NotCompared(f"cannot read the accepted list: {type(e).__name__}") from None
    dsns = [os.environ.get(TARGET_ENV), os.environ.get(REFERENCE_ENV)]
    if not all(dsns):
        raise NotCompared(f"set {TARGET_ENV} and {REFERENCE_ENV}")
    try:
        import psycopg2
    except ImportError:
        raise NotCompared("psycopg2 is not installed (scripts/requirements.txt)") from None

    target_id, target = read_side(psycopg2, "target", dsns[0])
    reference_id, reference = read_side(psycopg2, "reference", dsns[1])
    if target_id == reference_id:
        raise NotCompared("the target and the reference are the same database")
    for name, side in (("target", target), ("reference", reference)):
        if ("table", None, "_sqlx_migrations") not in side:
            raise NotCompared(f"the {name} was not built by the migrator (no _sqlx_migrations)")

    found = differences(target, reference)
    unpinned = {line for line in accepted if line.endswith("\t*")}
    used, new = set(), []
    for d in found:
        any_definition = d[0].rpartition("\t")[0] + "\t*"
        if d[0] in accepted:
            used.add(d[0])
        elif any_definition in unpinned:
            used.add(any_definition)
            print(f"# accepted without a digest; pin it as: {d[0]}")
        else:
            new.append(d)
    for line, have, want in new:
        print(line)
        if args.definitions:
            print(f"#   target:    {have!r}\n#   reference: {want!r}")
    gone = sorted(accepted - used)
    for line in gone:
        print(f"# accepted, not found any more: {line}")
    print(
        f"# {len(found)} difference(s), {len(found) - len(new)} accepted, "
        f"{len(new)} not accepted; {len(gone)} accepted line(s) not found"
    )
    return 1 if new else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare a database's schema with the one the migrations build.",
        epilog=f"The two DSNs are read from {TARGET_ENV} and {REFERENCE_ENV}. "
        "Exit: 0 all accepted, 1 a difference is not, 2 nothing was compared.",
    )
    parser.add_argument(
        "--accepted", required=True, metavar="FILE", help="the accepted differences (may be empty)"
    )
    parser.add_argument(
        "--definitions", action="store_true", help="also print both sides of each new difference"
    )
    try:
        return run(parser.parse_args(argv))
    except NotCompared as e:
        print(f"schema_diff.py: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

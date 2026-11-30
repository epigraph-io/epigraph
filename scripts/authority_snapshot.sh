#!/usr/bin/env bash
#
# authority_snapshot.sh: regenerate docs/tenancy/authority-snapshot.txt
# (backlog 055c6c0c).
#
# Runs scripts/authority_snapshot.sql with psql against $DATABASE_URL and
# writes its rows, one per line, to docs/tenancy/authority-snapshot.txt (or to
# the path given as the first argument). The test
# crates/epigraph-db/tests/authority_snapshot.rs runs the same SQL on a fresh
# database migrated from empty and fails on any difference from the committed
# file, so:
#
#   * point DATABASE_URL at a FRESH database migrated from empty with
#     epigraph-migrate (for example the one `cargo test` uses in CI), never at
#     a production database: the file records what the migrations produce;
#   * run it in the same pull request as any migration that changes a
#     function (definer or invoker), a view's options or definition, an RLS
#     policy or flag, a grant, a role's attributes, settings or memberships,
#     or a trigger on claims, edges, papers or mass_functions, and commit the
#     file;
#   * a branch that merges after another authority-changing migration lands
#     regenerates the file at merge, on a database migrated from the merged
#     tree.
#
#   DATABASE_URL=postgres://user@host:5432/<fresh db> scripts/authority_snapshot.sh
#
# The migrating login's name never appears in the output: an object owned by
# (or a privilege held by) the database owner prints as <migrator>. So any
# login that both owns the database and ran the migrations gives the same
# file, as CI's and `cargo test`'s databases do. A database created by one
# login and migrated by another prints the migrating login's objects under its
# real name, and the file then differs.
set -euo pipefail

if [ -z "${DATABASE_URL:-}" ]; then
    echo "authority_snapshot.sh: set DATABASE_URL to a fresh database migrated from empty" >&2
    exit 64
fi

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
out=${1:-"$root/docs/tenancy/authority-snapshot.txt"}
tmp=$(mktemp "${out}.XXXXXX")
trap 'rm -f "$tmp"' EXIT

# search_path is pinned because deparsed expressions and argument types are
# schema-qualified when their schema is not on it; the test pins the same path.
PGOPTIONS="${PGOPTIONS:+$PGOPTIONS }-c search_path=public" \
    psql "$DATABASE_URL" --no-psqlrc --quiet --tuples-only --no-align \
        --set ON_ERROR_STOP=1 --file "$root/scripts/authority_snapshot.sql" >"$tmp"

mv "$tmp" "$out"
trap - EXIT
echo "authority_snapshot.sh: wrote $(wc -l <"$out") lines to $out" >&2

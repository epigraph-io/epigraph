#!/usr/bin/env python3
"""The Python half of PR-15's maintenance-DSN rule, in one place.

Every operator script in `scripts/` that enumerates or UPDATEs the claim corpus
must connect on `MAINTENANCE_DATABASE_URL` when one is set: those statements run
corpus-wide, and once RLS is active (PR-17) an ordinary application connection
makes every one of them match a subset — the SELECTs see less, the UPDATEs touch
nothing, and the script exits 0.

This module exists rather than the two-line expression it replaces because the
precedence swap needs a GUARD, and nineteen copies of a guard is nineteen places
for it to drift. It deliberately imports nothing outside the standard library:
`theme_lib` pulls in numpy and psycopg2, and most of the scripts that need this
rule need neither, so routing them through `theme_lib` would have added a hard
dependency to seventeen files as a side effect of a DSN change.

`scripts/` is on `sys.path` when a script in it is run directly (the mode every
one of these is written for), so `from maintenance_dsn import maintenance_dsn`
resolves the same way `import theme_lib` already does.
"""
import os
import sys
import urllib.parse


def effective_database(dsn):
    """The database a libpq DSN actually connects to, or None if unknowable.

    The written path if there is one, else the username: libpq — and sqlx —
    default the database to the role name, so two pathless DSNs differing only
    in role reach two DIFFERENT databases while comparing equal on their path.
    Mirrors `epigraph_db::resolve_maintenance_url`'s `db_of` exactly.

    Returns None for a key=value DSN or anything else unparseable, so an
    unrecognised spelling degrades to "no opinion" rather than to a spurious
    refusal that would brick a working configuration.
    """
    if not dsn:
        return None
    try:
        parts = urllib.parse.urlsplit(dsn)
    except ValueError:
        return None
    if parts.scheme not in ("postgres", "postgresql"):
        return None
    try:
        username = parts.username
    except ValueError:
        username = None
    return parts.path.lstrip("/") or username or None


def require_same_database(dsn_a, name_a, dsn_b, name_b):
    """Refuse if two DSNs name different effective databases.

    Extracted so the split-role scripts — the ones whose second connection is
    not `DATABASE_URL` — get the identical rule rather than an approximation of
    it. Silent on any pair where either database cannot be determined.

    Raises:
        RuntimeError: when both are known and they differ.
    """
    db_a = effective_database(dsn_a)
    db_b = effective_database(dsn_b)
    if db_a and db_b and db_a != db_b:
        raise RuntimeError(
            f"{name_a} names database {db_a!r} but {name_b} names {db_b!r}. A "
            "maintenance connection to a different database does not error — it reads "
            "zero rows and writes nowhere. Refusing. Point both at the same database "
            "and vary only the role."
        )


class NoDatabaseConfigured(RuntimeError):
    """Neither `MAINTENANCE_DATABASE_URL` nor `DATABASE_URL` is set.

    A RuntimeError, like the database-mismatch refusal, so a caller that
    handles one handles both.
    """


NO_DSN_MESSAGE = (
    "no database configured: set MAINTENANCE_DATABASE_URL (preferred) or "
    "DATABASE_URL, or pass --database-url. There is no built-in default: a "
    "default DSN is a live database a run with a forgotten environment file "
    "would silently read from and write to."
)


def maintenance_dsn():
    """Resolve the DSN a corpus-wide script should connect on.

    `MAINTENANCE_DATABASE_URL` wins, then `DATABASE_URL`. With neither set this
    RAISES; there is no fallback DSN and no parameter to supply one (backlog
    62bdae04). These scripts used to fall back to a hard-coded DSN naming the
    live database under a privileged role, so a run on a host whose environment
    file was missing went to that database instead of failing. A caller that
    takes `--database-url` resolves AFTER parsing, never in the argparse
    default (which runs before the command line is read):

        args.database_url = args.database_url or maintenance_dsn()

    THE DATABASE-NAME GUARD IS THE REASON THIS IS A FUNCTION. Giving
    `MAINTENANCE_DATABASE_URL` precedence is a footgun on its own: an operator
    pointing `DATABASE_URL` at a scratch database while a sibling job has
    exported `MAINTENANCE_DATABASE_URL` would have every statement in this
    script family silently redirected, and several of these scripts write. A
    maintenance connection to the wrong database does not error — it reads zero
    rows and writes nowhere. So when both variables are set and they name
    different effective databases, this raises. That is the same rule, for the
    same reason, as `epigraph_db::resolve_maintenance_url`.

    Host and port are NOT compared. The Rust side warns on them; these are
    one-shots with no shared logging contract, and refusing on host equality
    would break every deployment where `localhost`, `127.0.0.1` and a container
    DNS name denote the same server. The residual — a same-named database on a
    different cluster — is documented rather than caught here.

    It says nothing about PRIVILEGE, which a DSN does not show. A script that
    writes calls `require_maintenance_session` on the connection it opens.

    Raises:
        NoDatabaseConfigured: when neither variable is set.
        RuntimeError: when both variables are set and name different databases.
    """
    maintenance = os.environ.get("MAINTENANCE_DATABASE_URL")
    application = os.environ.get("DATABASE_URL")
    if not maintenance:
        if application:
            return application
        raise NoDatabaseConfigured(NO_DSN_MESSAGE)

    require_same_database(
        maintenance, "MAINTENANCE_DATABASE_URL", application, "DATABASE_URL"
    )
    return maintenance


class NotMaintenanceSession(RuntimeError):
    """The session does not bypass row-level security, so it sees a subset.

    A RuntimeError, like the module's other refusals.
    """


def session_sees_every_claim(conn):
    """Whether row-level security leaves this session `claims` whole.

    The rule is the DATABASE'S own, asked of the database: true when
    `epigraph_bypass()` holds (membership of `epigraph_maintenance`, the
    function the row policies themselves call), when the CURRENT role is a
    superuser or BYPASSRLS, or when `claims` has no row-level security at
    all. It is not a Python restatement that could drift from the policies.

    The current role, not the login: PostgreSQL applies those two attributes
    to `current_user`, so a BYPASSRLS login that has SET ROLE to an ordinary
    one is narrowed. (`epigraph_bypass()` goes by the login, so a superuser
    or maintenance login with a role set still passes through it.)

    The probe's transaction is rolled back, so call it right after connecting.
    """
    with conn.cursor() as cur:
        cur.execute("SELECT c.relrowsecurity, r.rolsuper OR r.rolbypassrls, "
                    "       to_regprocedure('public.epigraph_bypass()') IS NOT NULL "
                    "FROM pg_class c, pg_roles r "
                    "WHERE c.oid = 'public.claims'::regclass AND r.rolname = current_user")
        rls, privileged, has_fn = cur.fetchone()
        bypass = False
        if rls and not privileged and has_fn:
            cur.execute("SELECT public.epigraph_bypass()")
            bypass = cur.fetchone()[0]
    conn.rollback()
    return bool(not rls or privileged or bypass)


NOT_BYPASSING = (
    "this session does not bypass row-level security on claims "
    "(epigraph_bypass() is false)"
)


def require_maintenance_session(conn):
    """Refuse unless this session reads and writes `claims` whole
    (`session_sees_every_claim`).

    Every script here that writes calls this on its connection before it
    reads or writes any data (backlog 62bdae04). On a login that row-level
    security applies to, a corpus-wide DELETE matches only the visible subset
    and the script would exit 0. A run that writes nothing calls
    `warn_unless_maintenance_session` instead.

    Raises:
        NotMaintenanceSession: when row-level security narrows this session.
    """
    if not session_sees_every_claim(conn):
        raise NotMaintenanceSession(
            f"{NOT_BYPASSING}, so it would read and write only a subset. "
            "Run as the maintenance login: set MAINTENANCE_DATABASE_URL."
        )


def warn_unless_maintenance_session(conn):
    """The probe for a run that writes nothing: warn on stderr, never refuse.

    A read-only login may do a dry run, but its counts are then that login's
    view, not the corpus the writing run would touch. A probe that fails (a
    login that may not call `epigraph_bypass()`, say) is a warning too: a run
    that writes nothing must not start failing on it.
    """
    try:
        sees_all = session_sees_every_claim(conn)
    except Exception as e:  # noqa: BLE001  (no driver is imported here to name its error)
        conn.rollback()
        print(f"WARNING: could not tell whether this session sees every claim ({e}); "
              "what this run reports may cover only a subset.", file=sys.stderr)
        return
    if not sees_all:
        print(f"WARNING: {NOT_BYPASSING}, so what this run reports covers only the claims "
              "this login can read. A writing run needs MAINTENANCE_DATABASE_URL.",
              file=sys.stderr)

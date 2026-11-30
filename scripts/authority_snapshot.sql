-- Authority-surface snapshot of an EpiGraph database (backlog 055c6c0c).
--
-- One plain SELECT (no psql meta-commands, no bind parameters) that returns one
-- text column, one row per line of docs/tenancy/authority-snapshot.txt. It is
-- run two ways and must print the same bytes both ways:
--
--   * scripts/authority_snapshot.sh runs it with psql against $DATABASE_URL and
--     writes the committed file (the regeneration command);
--   * crates/epigraph-db/tests/authority_snapshot.rs runs it (include_str!) on a
--     fresh database migrated from empty and diffs the result against the file.
--
-- What it covers, all in schema public (the migrations create no other schema),
-- leaving out objects that belong to an extension:
--
--   definer   every SECURITY DEFINER function: signature, owner, md5 of the
--             body, pinned settings, and whether PUBLIC may EXECUTE it;
--   table     every table: owner, ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
--   policy    every RLS policy: table, name, permissive/restrictive, command,
--             roles, USING and WITH CHECK expressions;
--   grant     schema, table/view/sequence, column and function privileges held
--             by the roles the migrations create (and PUBLIC, except function
--             EXECUTE, which PUBLIC holds on every function by default and is
--             therefore reported for definers only, on their own row);
--   defacl    ALTER DEFAULT PRIVILEGES entries;
--   role      SUPERUSER / BYPASSRLS / CREATEROLE / CREATEDB / REPLICATION of
--             the roles the migrations create;
--   member    role memberships between those roles;
--   trigger   the user triggers on claims, edges, papers and mass_functions.
--
-- Determinism rules (two fresh databases give byte-identical output):
--   * no OIDs, no database name, no timestamps, no grantor;
--   * the login that ran the migrations owns most objects, and its name is a
--     property of the deployment, not of the migrations: an owner equal to the
--     database owner prints as <migrator>;
--   * every ORDER BY and every aggregate ordering uses COLLATE "C";
--   * newlines inside deparsed expressions print as \n, NULL as -;
--   * the caller pins search_path to public (the .sh via PGOPTIONS, the test
--     with SET), because deparsed names are schema-qualified when not visible.
-- LOGIN is deliberately not reported: it is deployment state (migration 231
-- and its test flip epigraph_app's LOGIN on the shared test cluster).
-- Deparsed expression text can change across PostgreSQL major versions; the
-- file is generated on the major CI's postgres service runs, and a major
-- upgrade regenerates it.
WITH
roles(rolname) AS (
    VALUES ('epigraph_app'), ('epigraph_maintenance'), ('epigraph_seed'),
           ('epigraph_identity_attestor'), ('epigraph_bba_guard_owner'),
           ('epigraph_operator_link_retirer')
),
migrator AS (
    SELECT d.datdba AS oid FROM pg_catalog.pg_database d
    WHERE d.datname = pg_catalog.current_database()
),
ns AS (
    SELECT n.oid FROM pg_catalog.pg_namespace n WHERE n.nspname = 'public'
),
-- Objects created by an extension (pgvector) are the extension's surface.
ext_member AS (
    SELECT dep.classid, dep.objid FROM pg_catalog.pg_depend dep WHERE dep.deptype = 'e'
),
fn AS (
    SELECT p.oid,
           p.proname::text || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')' AS sig,
           p.proowner, p.prosecdef, p.prosrc, p.proconfig,
           coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner)) AS acl
    FROM pg_catalog.pg_proc p
    WHERE p.pronamespace IN (SELECT oid FROM ns)
      AND NOT EXISTS (SELECT 1 FROM ext_member e
                      WHERE e.classid = 'pg_catalog.pg_proc'::regclass AND e.objid = p.oid)
),
rel AS (
    SELECT c.oid, c.relname::text AS relname, c.relkind, c.relowner,
           c.relrowsecurity, c.relforcerowsecurity,
           coalesce(c.relacl, pg_catalog.acldefault(
               CASE WHEN c.relkind = 'S' THEN 's'::"char" ELSE 'r'::"char" END, c.relowner)) AS acl
    FROM pg_catalog.pg_class c
    WHERE c.relnamespace IN (SELECT oid FROM ns)
      AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
      AND NOT EXISTS (SELECT 1 FROM ext_member e
                      WHERE e.classid = 'pg_catalog.pg_class'::regclass AND e.objid = c.oid)
),
-- A role id rendered without its OID: PUBLIC, <migrator>, or the role name.
who(oid, label) AS (
    SELECT 0::oid, 'PUBLIC'
    UNION ALL
    SELECT r.oid, CASE WHEN r.oid = (SELECT oid FROM migrator) THEN '<migrator>'
                       ELSE r.rolname::text END
    FROM pg_catalog.pg_roles r
),
reported(oid, label) AS (
    SELECT 0::oid, 'PUBLIC'
    UNION ALL
    SELECT r.oid, r.rolname::text FROM pg_catalog.pg_roles r JOIN roles USING (rolname)
),
lines(section, line) AS (
    -- definer | signature | owner | md5(body) | settings | PUBLIC execute
    SELECT 1, 'definer | ' || f.sig
           || ' | owner=' || coalesce((SELECT w.label FROM who w WHERE w.oid = f.proowner), '?')
           || ' | md5=' || pg_catalog.md5(f.prosrc)
           || ' | config=' || coalesce(pg_catalog.array_to_string(f.proconfig, ','), '-')
           || ' | public_execute=' || (EXISTS (
                  SELECT 1 FROM pg_catalog.aclexplode(f.acl) a
                  WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE'))::text
    FROM fn f WHERE f.prosecdef

    UNION ALL
    -- table | name | owner | rls | force_rls
    SELECT 2, 'table | ' || r.relname
           || ' | owner=' || coalesce((SELECT w.label FROM who w WHERE w.oid = r.relowner), '?')
           || ' | rls=' || r.relrowsecurity::text
           || ' | force_rls=' || r.relforcerowsecurity::text
    FROM rel r WHERE r.relkind IN ('r', 'p')

    UNION ALL
    -- policy | table | name | permissive | cmd | roles | using | with check
    SELECT 3, 'policy | ' || p.tablename::text || ' | ' || p.policyname::text
           || ' | ' || p.permissive || ' | ' || p.cmd
           || ' | roles=' || (SELECT pg_catalog.string_agg(x::text, ',' ORDER BY x::text COLLATE "C")
                             FROM pg_catalog.unnest(p.roles) x)
           || ' | using=' || coalesce(p.qual, '-')
           || ' | with_check=' || coalesce(p.with_check, '-')
    FROM pg_catalog.pg_policies p WHERE p.schemaname = 'public'

    UNION ALL
    -- grant | schema | name | grantee | privileges (* = WITH GRANT OPTION)
    SELECT 4, 'grant | schema | ' || n.nspname::text || ' | ' || g.label || ' | '
           || pg_catalog.string_agg(a.privilege_type || CASE WHEN a.is_grantable THEN '*' ELSE '' END,
                                    ',' ORDER BY a.privilege_type COLLATE "C")
    FROM pg_catalog.pg_namespace n
    CROSS JOIN LATERAL pg_catalog.aclexplode(
        coalesce(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) a
    JOIN reported g ON g.oid = a.grantee
    WHERE n.oid IN (SELECT oid FROM ns)
    GROUP BY n.nspname, g.label

    UNION ALL
    SELECT 4, 'grant | ' || CASE r.relkind WHEN 'S' THEN 'sequence' WHEN 'v' THEN 'view'
                                   WHEN 'm' THEN 'matview' WHEN 'f' THEN 'foreign' ELSE 'table' END
           || ' | ' || r.relname || ' | ' || g.label || ' | '
           || pg_catalog.string_agg(a.privilege_type || CASE WHEN a.is_grantable THEN '*' ELSE '' END,
                                    ',' ORDER BY a.privilege_type COLLATE "C")
    FROM rel r
    CROSS JOIN LATERAL pg_catalog.aclexplode(r.acl) a
    JOIN reported g ON g.oid = a.grantee
    GROUP BY r.relkind, r.relname, g.label

    UNION ALL
    SELECT 4, 'grant | column | ' || r.relname || '.' || att.attname::text || ' | ' || g.label || ' | '
           || pg_catalog.string_agg(a.privilege_type || CASE WHEN a.is_grantable THEN '*' ELSE '' END,
                                    ',' ORDER BY a.privilege_type COLLATE "C")
    FROM rel r
    JOIN pg_catalog.pg_attribute att ON att.attrelid = r.oid
         AND att.attnum > 0 AND NOT att.attisdropped AND att.attacl IS NOT NULL
    CROSS JOIN LATERAL pg_catalog.aclexplode(att.attacl) a
    JOIN reported g ON g.oid = a.grantee
    GROUP BY r.relname, att.attname, g.label

    UNION ALL
    SELECT 4, 'grant | function | ' || f.sig || ' | ' || g.label || ' | '
           || pg_catalog.string_agg(a.privilege_type || CASE WHEN a.is_grantable THEN '*' ELSE '' END,
                                    ',' ORDER BY a.privilege_type COLLATE "C")
    FROM fn f
    CROSS JOIN LATERAL pg_catalog.aclexplode(f.acl) a
    JOIN reported g ON g.oid = a.grantee AND a.grantee <> 0
    GROUP BY f.sig, g.label

    UNION ALL
    -- defacl | owner role | schema | object type | grantee | privileges
    SELECT 5, 'defacl | ' || coalesce((SELECT w.label FROM who w WHERE w.oid = d.defaclrole), '?')
           || ' | ' || coalesce((SELECT n.nspname::text FROM pg_catalog.pg_namespace n
                                 WHERE n.oid = d.defaclnamespace), '*')
           || ' | ' || d.defaclobjtype::text
           || ' | ' || coalesce((SELECT w.label FROM who w WHERE w.oid = a.grantee), '?') || ' | '
           || pg_catalog.string_agg(a.privilege_type || CASE WHEN a.is_grantable THEN '*' ELSE '' END,
                                    ',' ORDER BY a.privilege_type COLLATE "C")
    FROM pg_catalog.pg_default_acl d
    CROSS JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) a
    GROUP BY d.defaclrole, d.defaclnamespace, d.defaclobjtype, a.grantee

    UNION ALL
    -- role | name | attributes (a role the migrations should have created but
    -- that is absent prints as missing)
    SELECT 6, 'role | ' || roles.rolname || ' | ' || coalesce(
               'super=' || r.rolsuper::text
               || ' | bypassrls=' || r.rolbypassrls::text
               || ' | createrole=' || r.rolcreaterole::text
               || ' | createdb=' || r.rolcreatedb::text
               || ' | replication=' || r.rolreplication::text,
               'missing')
    FROM roles LEFT JOIN pg_catalog.pg_roles r ON r.rolname = roles.rolname

    UNION ALL
    -- member | role | member | admin option
    SELECT 7, 'member | ' || gr.rolname::text || ' | ' || mr.rolname::text
           || ' | admin=' || m.admin_option::text
    FROM pg_catalog.pg_auth_members m
    JOIN pg_catalog.pg_roles gr ON gr.oid = m.roleid
    JOIN pg_catalog.pg_roles mr ON mr.oid = m.member
    WHERE gr.rolname IN (SELECT rolname FROM roles)
      AND mr.rolname IN (SELECT rolname FROM roles)

    UNION ALL
    -- trigger | table | name | enabled (O origin, D disabled, R replica, A always) | definition
    SELECT 8, 'trigger | ' || c.relname::text || ' | ' || t.tgname::text
           || ' | enabled=' || t.tgenabled::text
           || ' | ' || pg_catalog.pg_get_triggerdef(t.oid)
    FROM pg_catalog.pg_trigger t
    JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
    WHERE c.relnamespace IN (SELECT oid FROM ns)
      AND c.relname IN ('claims', 'edges', 'papers', 'mass_functions')
      AND NOT t.tgisinternal
)
-- A deparsed expression (a policy qual, a trigger's WHEN) can span lines;
-- one item stays one line of the file.
SELECT pg_catalog.replace(line, E'\n', '\n')::text AS line FROM (
    SELECT 0 AS section, '# EpiGraph authority-surface snapshot. Generated; do not edit by hand.' AS line
    UNION ALL
    SELECT 0, '# Regenerate on a fresh database migrated from empty: DATABASE_URL=<that database> scripts/authority_snapshot.sh'
    UNION ALL
    SELECT section, line FROM lines
) s
ORDER BY section, line COLLATE "C"

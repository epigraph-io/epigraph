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
--   function  EVERY function, invoker or definer (the RLS policy helpers and
--             the trigger functions are invokers): signature, owner, SECURITY
--             DEFINER/INVOKER, language, LEAKPROOF, md5 of the body, pinned
--             settings, and whether PUBLIC may EXECUTE it;
--   view      every view and materialized view: owner, options
--             (security_invoker, security_barrier, check_option), md5 of the
--             deparsed definition;
--   table     every table: owner, ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
--   policy    every RLS policy: table, name, permissive/restrictive, command,
--             roles, USING and WITH CHECK expressions;
--   grant     database, schema, table/view/sequence, column and function
--             privileges held by ANY grantee except the login that ran the
--             migrations (PUBLIC's function EXECUTE is on the function row);
--   defacl    ALTER DEFAULT PRIVILEGES entries;
--   role      SUPERUSER / BYPASSRLS / CREATEROLE / CREATEDB / REPLICATION /
--             INHERIT of every reported role (below);
--   setting   ALTER ROLE ... SET entries of the reported roles that apply to
--             this database, and ALTER DATABASE ... SET entries of it;
--   member    the role memberships a reported role holds;
--   trigger   the user triggers on claims, edges, papers and mass_functions.
--
-- The reported roles are the seven roles the migrations create (an absent one
-- prints as missing) plus every other role that, in THIS database, holds a
-- privilege, owns a public object, is named by a policy or appears in a
-- default-privilege entry. Privileges, ownership and policies are per
-- database, so a role another test created on the same cluster is not
-- reported unless the migrations gave it something here, while a new role a
-- migration creates and grants to appears with its attributes and grants.
--
-- Determinism rules (two fresh databases give byte-identical output):
--   * no OIDs, no database name, no timestamps, no grantor;
--   * the login that ran the migrations owns most objects, and its name is a
--     property of the deployment, not of the migrations: an owner or grantee
--     equal to the database owner prints as <migrator>, and that login's own
--     grants, attributes and memberships are not reported. The file is
--     therefore the same for any login that both owns and migrated the
--     database (a database created by one login and migrated by another
--     prints the migrating login's objects under its real name);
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
           ('epigraph_operator_link_retirer'), ('epigraph_frame_purger')
),
this_db AS (
    SELECT d.oid, d.datdba, d.datacl FROM pg_catalog.pg_database d
    WHERE d.datname = pg_catalog.current_database()
),
migrator AS (
    SELECT datdba AS oid FROM this_db
),
ns AS (
    SELECT n.oid, n.nspname, n.nspowner, n.nspacl
    FROM pg_catalog.pg_namespace n WHERE n.nspname = 'public'
),
-- Objects created by an extension (pgvector) are the extension's surface.
ext_member AS (
    SELECT dep.classid, dep.objid FROM pg_catalog.pg_depend dep WHERE dep.deptype = 'e'
),
fn AS (
    SELECT p.oid,
           p.proname::text || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')' AS sig,
           p.proowner, p.prosecdef, p.proleakproof, l.lanname::text AS lang,
           -- A SQL-standard body (BEGIN ATOMIC) lives in prosqlbody, not prosrc.
           p.prosrc || coalesce(E'\n' || pg_catalog.pg_get_function_sqlbody(p.oid), '') AS body,
           p.proconfig,
           coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner)) AS acl
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_language l ON l.oid = p.prolang
    WHERE p.pronamespace IN (SELECT oid FROM ns)
      AND NOT EXISTS (SELECT 1 FROM ext_member e
                      WHERE e.classid = 'pg_catalog.pg_proc'::regclass AND e.objid = p.oid)
),
rel AS (
    SELECT c.oid, c.relname::text AS relname, c.relkind, c.relowner,
           c.relrowsecurity, c.relforcerowsecurity, c.reloptions,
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
-- Every privilege on a covered object, without its grantor:
-- kind | name | grantee | privilege (* = WITH GRANT OPTION).
acl(kind, name, grantee, priv) AS (
    SELECT 'database', '(this database)', a.grantee,
           a.privilege_type || CASE WHEN a.is_grantable THEN '*' ELSE '' END
    FROM this_db d
    CROSS JOIN LATERAL pg_catalog.aclexplode(
        coalesce(d.datacl, pg_catalog.acldefault('d', d.datdba))) a

    UNION ALL
    SELECT 'schema', n.nspname::text, a.grantee,
           a.privilege_type || CASE WHEN a.is_grantable THEN '*' ELSE '' END
    FROM ns n
    CROSS JOIN LATERAL pg_catalog.aclexplode(
        coalesce(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) a

    UNION ALL
    SELECT CASE r.relkind WHEN 'S' THEN 'sequence' WHEN 'v' THEN 'view'
                          WHEN 'm' THEN 'matview' WHEN 'f' THEN 'foreign' ELSE 'table' END,
           r.relname, a.grantee,
           a.privilege_type || CASE WHEN a.is_grantable THEN '*' ELSE '' END
    FROM rel r
    CROSS JOIN LATERAL pg_catalog.aclexplode(r.acl) a

    UNION ALL
    SELECT 'column', r.relname || '.' || att.attname::text, a.grantee,
           a.privilege_type || CASE WHEN a.is_grantable THEN '*' ELSE '' END
    FROM rel r
    JOIN pg_catalog.pg_attribute att ON att.attrelid = r.oid
         AND att.attnum > 0 AND NOT att.attisdropped AND att.attacl IS NOT NULL
    CROSS JOIN LATERAL pg_catalog.aclexplode(att.attacl) a

    UNION ALL
    -- PUBLIC's EXECUTE is reported on the function's own row.
    SELECT 'function', f.sig, a.grantee,
           a.privilege_type || CASE WHEN a.is_grantable THEN '*' ELSE '' END
    FROM fn f
    CROSS JOIN LATERAL pg_catalog.aclexplode(f.acl) a
    WHERE a.grantee <> 0
),
-- The roles whose attributes, settings and memberships are printed.
reported(oid) AS (
    SELECT r.oid FROM pg_catalog.pg_roles r JOIN roles USING (rolname)
    UNION
    SELECT a.grantee FROM acl a WHERE a.grantee <> 0
    UNION
    SELECT r.relowner FROM rel r
    UNION
    SELECT f.proowner FROM fn f
    UNION
    SELECT n.nspowner FROM ns n
    UNION
    SELECT x FROM pg_catalog.pg_policy pol
    CROSS JOIN LATERAL pg_catalog.unnest(pol.polroles) x
    WHERE pol.polrelid IN (SELECT oid FROM rel) AND x <> 0
    UNION
    SELECT d.defaclrole FROM pg_catalog.pg_default_acl d
    UNION
    SELECT a.grantee FROM pg_catalog.pg_default_acl d
    CROSS JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) a WHERE a.grantee <> 0
    EXCEPT
    SELECT oid FROM migrator
),
lines(section, line) AS (
    -- function | signature | owner | security | language | leakproof | md5(body) | settings | PUBLIC execute
    SELECT 1, 'function | ' || f.sig
           || ' | owner=' || coalesce((SELECT w.label FROM who w WHERE w.oid = f.proowner), '?')
           || ' | security=' || CASE WHEN f.prosecdef THEN 'definer' ELSE 'invoker' END
           || ' | lang=' || f.lang
           || ' | leakproof=' || f.proleakproof::text
           || ' | md5=' || pg_catalog.md5(f.body)
           || ' | config=' || coalesce(pg_catalog.array_to_string(f.proconfig, ','), '-')
           || ' | public_execute=' || (EXISTS (
                  SELECT 1 FROM pg_catalog.aclexplode(f.acl) a
                  WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE'))::text
    FROM fn f

    UNION ALL
    -- view | name | kind | owner | options | md5(definition)
    SELECT 2, 'view | ' || r.relname
           || ' | ' || CASE r.relkind WHEN 'v' THEN 'view' ELSE 'matview' END
           || ' | owner=' || coalesce((SELECT w.label FROM who w WHERE w.oid = r.relowner), '?')
           || ' | options=' || coalesce((SELECT pg_catalog.string_agg(o, ',' ORDER BY o COLLATE "C")
                                         FROM pg_catalog.unnest(r.reloptions) o), '-')
           || ' | md5=' || pg_catalog.md5(pg_catalog.pg_get_viewdef(r.oid))
    FROM rel r WHERE r.relkind IN ('v', 'm')

    UNION ALL
    -- table | name | owner | rls | force_rls
    SELECT 3, 'table | ' || r.relname
           || ' | owner=' || coalesce((SELECT w.label FROM who w WHERE w.oid = r.relowner), '?')
           || ' | rls=' || r.relrowsecurity::text
           || ' | force_rls=' || r.relforcerowsecurity::text
    FROM rel r WHERE r.relkind IN ('r', 'p')

    UNION ALL
    -- policy | table | name | permissive | cmd | roles | using | with check
    SELECT 4, 'policy | ' || p.tablename::text || ' | ' || p.policyname::text
           || ' | ' || p.permissive || ' | ' || p.cmd
           || ' | roles=' || (SELECT pg_catalog.string_agg(x::text, ',' ORDER BY x::text COLLATE "C")
                             FROM pg_catalog.unnest(p.roles) x)
           || ' | using=' || coalesce(p.qual, '-')
           || ' | with_check=' || coalesce(p.with_check, '-')
    FROM pg_catalog.pg_policies p WHERE p.schemaname = 'public'

    UNION ALL
    -- grant | kind | name | grantee | privileges
    SELECT 5, 'grant | ' || a.kind || ' | ' || a.name || ' | '
           || coalesce((SELECT w.label FROM who w WHERE w.oid = a.grantee), '?') || ' | '
           || pg_catalog.string_agg(a.priv, ',' ORDER BY a.priv COLLATE "C")
    -- Two grantors can grant one privilege; the grantor is not printed.
    FROM (SELECT DISTINCT kind, name, grantee, priv FROM acl) a
    WHERE a.grantee <> (SELECT oid FROM migrator)
    GROUP BY a.kind, a.name, a.grantee

    UNION ALL
    -- defacl | owner role | schema | object type | grantee | privileges
    SELECT 6, 'defacl | ' || coalesce((SELECT w.label FROM who w WHERE w.oid = d.defaclrole), '?')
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
    -- role | name | attributes
    SELECT 7, 'role | ' || r.rolname::text
           || ' | super=' || r.rolsuper::text
           || ' | bypassrls=' || r.rolbypassrls::text
           || ' | createrole=' || r.rolcreaterole::text
           || ' | createdb=' || r.rolcreatedb::text
           || ' | replication=' || r.rolreplication::text
           || ' | inherit=' || r.rolinherit::text
    FROM pg_catalog.pg_roles r WHERE r.oid IN (SELECT oid FROM reported)

    UNION ALL
    -- a role the migrations should have created but that is absent
    SELECT 7, 'role | ' || roles.rolname || ' | missing'
    FROM roles
    WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = roles.rolname)

    UNION ALL
    -- setting | role, or (all roles) | scope | name=value
    SELECT 8, 'setting | '
           || CASE WHEN s.setrole = 0 THEN '(all roles)'
                   ELSE coalesce((SELECT w.label FROM who w WHERE w.oid = s.setrole), '?') END
           || ' | ' || CASE WHEN s.setdatabase = 0 THEN 'all databases' ELSE 'this database' END
           || ' | ' || cfg
    FROM pg_catalog.pg_db_role_setting s
    CROSS JOIN LATERAL pg_catalog.unnest(s.setconfig) cfg
    WHERE (s.setrole IN (SELECT oid FROM reported)
           AND s.setdatabase IN (0, (SELECT oid FROM this_db)))
       OR (s.setrole = 0 AND s.setdatabase = (SELECT oid FROM this_db))

    UNION ALL
    -- member | role | member | admin option (two grantors print one line)
    SELECT DISTINCT 9, 'member | '
           || coalesce((SELECT w.label FROM who w WHERE w.oid = m.roleid), '?')
           || ' | ' || mr.rolname::text
           || ' | admin=' || m.admin_option::text
    FROM pg_catalog.pg_auth_members m
    JOIN pg_catalog.pg_roles mr ON mr.oid = m.member
    WHERE m.member IN (SELECT oid FROM reported)

    UNION ALL
    -- trigger | table | name | enabled (O origin, D disabled, R replica, A always) | definition
    SELECT 10, 'trigger | ' || c.relname::text || ' | ' || t.tgname::text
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

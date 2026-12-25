-- 500_relation_registry_agent_links.sql
-- Register `OPERATED_BY` and `MANUFACTURED_BY`, and enforce the endpoint types
-- of `associated_with` and `tests_hypothesis` (backlog 0bd0d926).
--
-- WHY
-- `public.relation_registry` (416) mirrors
-- `epigraph_core::relation_registry::REGISTRY`. The Rust registry gains two
-- relations and enforces two it already types; the mirror follows.
--
-- CHANGE
--   * `OPERATED_BY` and `MANUFACTURED_BY`: agent -> agent, no belief movement,
--     no PROV-O term, a structural verb, enforced on write;
--   * `associated_with` (activity or experiment -> agent) and
--     `tests_hypothesis` (experiment -> claim): `enforced_on_write` set, their
--     types unchanged.
-- `epigraph-db/tests/relation_registry_416.rs` holds the two sides equal.
--
-- EXISTING ROWS
-- Read, never changed. This file refuses (55000, nothing changed) when an edge
-- of one of the four relations, retired or not, has ends the registry does not
-- admit, and names each relation, the two types and the count. To list them:
--   SELECT id, relationship, source_type, target_type, valid_to FROM edges
--    WHERE (relationship IN ('OPERATED_BY', 'MANUFACTURED_BY')
--           AND (source_type <> 'agent' OR target_type <> 'agent'))
--       OR (relationship = 'associated_with'
--           AND (source_type NOT IN ('activity', 'experiment')
--                OR target_type <> 'agent'))
--       OR (relationship = 'tests_hypothesis'
--           AND (source_type <> 'experiment' OR target_type <> 'claim'));
-- `edges` is under FORCE ROW LEVEL SECURITY, so a role that sees only part of
-- it cannot give that answer: such a role is refused (42501).
--
-- ROLE: a superuser, or a role that reads every row of `edges` and owns
-- `relation_registry`. 416 grants no role the right to write that table, so the
-- maintenance login, or a BYPASSRLS role that is not the owner, passes the check
-- above and is then refused by the UPDATE (42501, nothing changed).
-- Only the exact spelling is the registered relation, as in the Rust `lookup`.
--
-- LOCKS
-- One read of `edges` under ACCESS SHARE, which blocks no read or write; its
-- time grows with the table. The registry rows are written after it.
--
-- UNDO: `docs/runbooks/500-undo.sql`. DEPLOY: no order against the binaries,
-- which enforce the Rust registry and do not read this table. A binary built
-- before this file can still write the ends it refuses, so an edge written
-- between the check and that binary's restart is not caught here.

SET LOCAL lock_timeout = '3s';
-- 001's dump header leaves `row_security = off` on a runner session, under
-- which a read of `edges` by a role row security applies to would raise.
SELECT pg_catalog.set_config('row_security', 'on', true);

DO $$
DECLARE
    v_wrong text;
    v_typed bigint;
BEGIN
    IF pg_catalog.row_security_active('public.edges') AND NOT public.epigraph_bypass() THEN
        RAISE EXCEPTION '500: role % does not read every row of edges, so it cannot say that '
                        'none has other ends; nothing was changed', current_user
            USING ERRCODE = '42501',
                  HINT = 'Run as a superuser, or as a role that reads every row of edges '
                         'and owns relation_registry.';
    END IF;

    SELECT string_agg(format('%s -%s-> %s: %s', w.source_type, w.relationship,
                             w.target_type, w.n), '; '
                      ORDER BY w.relationship, w.source_type, w.target_type)
      INTO v_wrong
      FROM (SELECT e.relationship, e.source_type, e.target_type, count(*) AS n
              FROM public.edges e
              JOIN (VALUES
                       ('OPERATED_BY', ARRAY['agent'], ARRAY['agent']),
                       ('MANUFACTURED_BY', ARRAY['agent'], ARRAY['agent']),
                       ('associated_with', ARRAY['activity', 'experiment'], ARRAY['agent']),
                       ('tests_hypothesis', ARRAY['experiment'], ARRAY['claim'])
                   ) AS r(relationship, domain_types, range_types)
                ON r.relationship = e.relationship
             WHERE NOT (e.source_type::text = ANY (r.domain_types)
                        AND e.target_type::text = ANY (r.range_types))
             GROUP BY 1, 2, 3) AS w;
    IF v_wrong IS NOT NULL THEN
        RAISE EXCEPTION '500: edges of a relation this file enforces have other ends (%); '
                        'nothing was changed', v_wrong
            USING ERRCODE = '55000',
                  HINT = 'Correct or delete them (this file''s header has the query that lists '
                         'them), then run it again.';
    END IF;

    UPDATE public.relation_registry r
       SET enforced_on_write = true
     WHERE (r.relationship = 'associated_with'
            AND r.domain_types = ARRAY['activity', 'experiment']
            AND r.range_types = ARRAY['agent'])
        OR (r.relationship = 'tests_hypothesis'
            AND r.domain_types = ARRAY['experiment']
            AND r.range_types = ARRAY['claim']);
    GET DIAGNOSTICS v_typed = ROW_COUNT;
    IF v_typed <> 2 THEN
        RAISE EXCEPTION '500: relation_registry does not hold associated_with and '
                        'tests_hypothesis with the types 416 gave them; nothing was changed'
            USING ERRCODE = '55000';
    END IF;
END $$;

INSERT INTO public.relation_registry
    (relationship, domain_types, range_types, moves_belief, prov_term, verb_event,
     enforced_on_write)
VALUES
    ('MANUFACTURED_BY', ARRAY['agent'], ARRAY['agent'], false, NULL, true, true),
    ('OPERATED_BY', ARRAY['agent'], ARRAY['agent'], false, NULL, true, true);

-- Migration 416: `relation_registry`, the SQL mirror of
-- `epigraph_core::relation_registry::REGISTRY` (backlog 0bd0d926).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- What an edge relationship connects, whether it moves belief, its PROV-O
-- term and whether it is a structural verb were restated per consumer: the
-- epistemic list in the MCP tool and in the edge repository, the PROV-O
-- mapping only in the export, and the belief movers in two SQL functions
-- (175's `edge_to_factor_type`, 386's `epigraph_relationship_moves_belief`).
-- The Rust registry is now the one source of truth. This table mirrors it
-- for future SQL readers; nothing reads it yet, and 175 and 386 keep their
-- own lists, which the 416 tests check against it.
--
-- ===================================================================
-- 2. WHAT
-- ===================================================================
--
-- (a) `public.relation_registry`, one row per registered relation:
--     `relationship` (canonical spelling, primary key), `domain_types` and
--     `range_types` (`entity_types.type_name` values; NULL means not yet
--     constrained), `moves_belief`, `prov_term`, `verb_event` and
--     `enforced_on_write`. A CHECK refuses a verb that moves belief.
-- (b) Seeded to equal the Rust `REGISTRY`.
--     `epigraph-db/tests/relation_registry_416.rs` fails when they differ,
--     when a named type is not in `entity_types`, and when a relation
--     registered as not moving belief mints a factor (`edge_to_factor_type`)
--     or is a belief mover for the recompute queue
--     (`epigraph_relationship_moves_belief`).
-- (c) Grants. The table is vocabulary, like `entity_types`. It has no
--     `claim_id`, no foreign key to `claims` and no tenancy columns, so it is
--     outside 069's tenancy coverage. The application role reads it and
--     writes none of it; only a migration changes it.
--
-- No function, trigger or policy is created, so there is no search_path to
-- pin. The undo is `docs/runbooks/416-undo.sql`.

CREATE TABLE public.relation_registry (
    relationship      text    PRIMARY KEY,
    domain_types      text[],
    range_types       text[],
    moves_belief      boolean NOT NULL,
    prov_term         text,
    verb_event        boolean NOT NULL,
    enforced_on_write boolean NOT NULL,
    CONSTRAINT relation_registry_verb_is_belief_neutral
        CHECK (NOT (verb_event AND moves_belief)),
    CONSTRAINT relation_registry_enforced_is_typed
        CHECK (NOT enforced_on_write
               OR (domain_types IS NOT NULL AND range_types IS NOT NULL))
);

COMMENT ON TABLE public.relation_registry IS
    'Migration 416: SQL mirror of epigraph_core::relation_registry::REGISTRY. Per edge '
    'relationship: endpoint entity types (NULL = unconstrained), whether it moves belief, '
    'its PROV-O term, whether it is a structural verb, and whether writers enforce its '
    'endpoint types. Changed only by migration.';

INSERT INTO public.relation_registry
    (relationship, domain_types, range_types, moves_belief, prov_term, verb_event,
     enforced_on_write)
VALUES
    ('associated_with', ARRAY['activity', 'experiment'], ARRAY['agent'],
        false, 'prov:wasAssociatedWith', true, false),
    ('based_on', ARRAY['source_artifact'], ARRAY['source_artifact'],
        false, 'prov:wasDerivedFrom', true, true),
    ('contradicts', NULL, NULL, true, NULL, false, false),
    ('corroborates', NULL, NULL, true, NULL, false, false),
    ('elaborates', NULL, NULL, true, NULL, false, false),
    ('frame_validates', NULL, NULL, true, NULL, false, false),
    ('generalizes', NULL, NULL, true, NULL, false, false),
    ('generated', ARRAY['activity', 'agent', 'claim', 'experiment', 'span'], NULL,
        false, 'prov:wasGeneratedBy', true, false),
    ('informs', NULL, NULL, true, NULL, false, false),
    ('refutes', NULL, NULL, true, NULL, false, false),
    ('specializes', NULL, NULL, true, NULL, false, false),
    ('supports', NULL, NULL, true, NULL, false, false),
    ('tests_hypothesis', ARRAY['experiment'], ARRAY['claim'],
        false, NULL, true, false),
    ('used', ARRAY['activity', 'experiment'], ARRAY['agent', 'source_artifact'],
        false, 'prov:used', true, true);

REVOKE ALL ON public.relation_registry FROM PUBLIC;

-- ===================================================================
-- GRANTS, guarded as every such block since 060 is. 077's default
-- privileges give the application role DML on a new table. This block takes
-- it back and leaves SELECT.
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE ALL ON public.relation_registry FROM epigraph_app';
        EXECUTE 'GRANT SELECT ON public.relation_registry TO epigraph_app';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_app absent; 416''s '
                     'relation_registry is reachable by its owner only.';
    END IF;
END $$;

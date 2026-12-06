-- ===================================================================
-- 394-undo.sql: take migration 394 (drop `edges_staging`) back out, in ONE
-- transaction, on the migration DSN (a superuser, or the login that owns
-- the schema's tables).
--
-- READ FIRST: there is no in-tree reader or writer to roll back to. The
-- route that read the table, `POST /api/v1/edges-staging/promote`, was
-- removed with 394; a binary from before that change serves it again once
-- the table exists.
--
-- WHAT IT DOES:
--   1. Re-creates `public.edges_staging` EMPTY in its 001 shape: columns,
--      defaults, the review-status CHECK, the primary key, the
--      (source_id, target_id, relationship) UNIQUE constraint, the three
--      indexes and the table comment.
--   2. Gives it the owner of `public.edges` (the migration login on a
--      database migrated by `epigraph-migrate`).
--   3. Re-attaches 166's statement-level `role_agent_write_check` trigger
--      (when `epigraph_role_agent_write_check()` exists).
--   4. Re-grants what a database migrated from empty gives it:
--      `epigraph_app` SELECT, INSERT, UPDATE, DELETE and
--      `epigraph_maintenance` SELECT, INSERT, UPDATE (each when the role
--      exists).
--
-- WHAT IT LOSES:
--   * Nothing: 394 refuses to drop a table holding a row, so the table it
--     dropped was empty.
--
-- WHAT IT LEAVES:
--   * 394's `_sqlx_migrations` row; delete it as well if 394 is to be
--     re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 394;
--
-- Idempotent: on a database that has the table, CREATE ... IF NOT EXISTS,
-- the trigger re-creation and the grants change nothing.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

CREATE TABLE IF NOT EXISTS public.edges_staging (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    source_id uuid NOT NULL,
    source_type character varying(50) DEFAULT 'claim'::character varying NOT NULL,
    target_id uuid NOT NULL,
    target_type character varying(50) DEFAULT 'claim'::character varying NOT NULL,
    relationship character varying(100) DEFAULT 'CORROBORATES'::character varying NOT NULL,
    properties jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    review_status character varying(20) DEFAULT 'pending'::character varying NOT NULL,
    reviewed_at timestamp with time zone,
    reviewed_by text,
    review_notes text,
    CONSTRAINT edges_staging_review_status_check CHECK (((review_status)::text = ANY ((ARRAY['pending'::character varying, 'approved'::character varying, 'rejected'::character varying, 'reclassified'::character varying, 'promoted'::character varying])::text[]))),
    CONSTRAINT edges_staging_pkey PRIMARY KEY (id),
    CONSTRAINT edges_staging_source_id_target_id_relationship_key UNIQUE (source_id, target_id, relationship)
);

COMMENT ON TABLE public.edges_staging IS 'Proposed edges from universal_match_staging.py awaiting human review. Approved rows are promoted to the production edges table by promote_staged_edges.py.';

CREATE INDEX IF NOT EXISTS idx_staging_relationship
    ON public.edges_staging USING btree (relationship);
CREATE INDEX IF NOT EXISTS idx_staging_review_status
    ON public.edges_staging USING btree (review_status);
CREATE INDEX IF NOT EXISTS idx_staging_similarity
    ON public.edges_staging USING btree ((((properties ->> 'similarity'::text))::double precision));

DO $$
DECLARE v_owner name;
BEGIN
    SELECT tableowner INTO v_owner FROM pg_catalog.pg_tables
     WHERE schemaname = 'public' AND tablename = 'edges';
    IF v_owner IS NOT NULL THEN
        EXECUTE format('ALTER TABLE public.edges_staging OWNER TO %I', v_owner);
    END IF;

    IF to_regprocedure('public.epigraph_role_agent_write_check()') IS NOT NULL THEN
        DROP TRIGGER IF EXISTS role_agent_write_check ON public.edges_staging;
        CREATE TRIGGER role_agent_write_check
            BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON public.edges_staging
            FOR EACH STATEMENT EXECUTE FUNCTION public.epigraph_role_agent_write_check();
    END IF;

    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON public.edges_staging TO epigraph_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        GRANT SELECT, INSERT, UPDATE ON public.edges_staging TO epigraph_maintenance;
    END IF;
END $$;

COMMIT;

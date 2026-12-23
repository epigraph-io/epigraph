-- ===================================================================
-- Migration 449: the per-space evidence vector store, and the first image
-- space (backlog 770e32e0, a partial; related c5f3bf83)
-- ===================================================================
--
-- `evidence.embedding` is one column with no record of which model wrote it.
-- A figure's caption vector (text model) and a figure's image vector (image
-- model) cannot both be kept there, and a search over the column cannot tell
-- them apart. 420 built the answer for claims: a registry of embedding spaces
-- and one vector per (claim, space). This file is the same store for
-- evidence, and registers the first space for image vectors.
--
-- NOTHING READS OR WRITES THE STORE YET except the repository functions that
-- ship with it. The image provider, the figure writer and the sketch route
-- come in a later change; caption vectors stay in `evidence.embedding`.
--
-- ===================================================================
-- 1. THE SPACE
-- ===================================================================
--
-- `jina-v4-1024`: provider `jina`, model `jina-embeddings-v4`, 1024
-- dimensions. The model's native output is 2048 dimensions, above the 2000
-- pgvector's HNSW can index as `vector`; the provider truncates on request,
-- and 1024 is the largest of the model's trained truncation sizes that can be
-- indexed (1536, the size this codebase asks for elsewhere, is not one of
-- them). A registry row is immutable (420): another dimension is another
-- space, never an edit.
--
-- WHAT A SPACE HOLDS is recorded here too: `embedding_spaces.holds`, 'claims'
-- (vectors in `claim_embeddings`, or in the `claims` column the space names)
-- or 'evidence' (vectors in `evidence_embeddings`). A job that walks the
-- registry needs it: without it, an audit counts every claim as missing from
-- the image space. It is recorded and not to be inferred, because an empty
-- space says nothing about its kind. 420's two rows, and any registration that
-- names no kind, are 'claims'. It is immutable like the rest of the row, so
-- 420's trigger function is re-stated with it, and the row guard below refuses
-- a vector for a space that does not hold evidence.
--
-- ===================================================================
-- 2. THE STORE
-- ===================================================================
--
-- `evidence_embeddings`, one vector per (evidence row, space). As in 420 the
-- column is an untyped `vector`, so each space gets a partial expression HNSW
-- index. A reader uses it only if it repeats the cast and the `space_id`
-- literal exactly:
--
--     ORDER BY vector::vector(1024) <=> $q::vector(1024)
--     WHERE space_id = '<the space id, as a literal>'
--
-- ===================================================================
-- 3. THE ROW GUARD (`epigraph_evidence_embedding_guard`)
-- ===================================================================
--
-- 420's guard, with the evidence row as the parent:
--
--   * WHO MAY WRITE, first: 42501 unless the session is a maintenance session
--     (`epigraph_bypass()`) or the evidence row's owner group is in its
--     writable set. Before the state checks, so a writer learns nothing about
--     evidence it may not write. The table's WITH CHECK runs only after every
--     BEFORE trigger, so a policy alone could not answer first.
--     `epigraph_definer_bypass()` is not consulted: inside this definer it is
--     always true;
--   * SEALED evidence carries no vector: 42501 when the evidence row has an
--     `evidence_encryption` row. The evidence row's own ciphertext, as 212
--     keys it, not its claim's: a seal leaves another group's evidence on the
--     claim in plaintext, and that evidence keeps its vectors;
--   * a space that holds CLAIMS, or a RETIRED one, takes no vector here, and a
--     vector has its space's dimension: 23514;
--   * a row's KEY is fixed: an UPDATE that changes `evidence_id` or
--     `space_id` is refused, 55000. The stamp in section 5 runs at INSERT, so
--     a moved row would otherwise keep the first evidence row's tenancy.
--
-- LOCKS, for 420's reasons: the evidence row FOR NO KEY UPDATE and the space
-- row FOR SHARE, before they are read. A seal or a re-own UPDATEs the
-- evidence row, so whichever comes second waits and then reads the committed
-- result. A writer of several evidence rows in one transaction must take them
-- in `evidence_id` order.
--
-- A missing evidence row or space is left to the foreign keys (23503).
--
-- ===================================================================
-- 4. THE COMMIT-TIME SEAL CHECK
-- ===================================================================
--
-- `evidence_encryption_seal_needs_no_embeddings`: an evidence row that gains
-- an `evidence_encryption` row must have no `evidence_embeddings` row when
-- the transaction commits (42501). It locks the evidence row before it looks,
-- the lock the row guard takes, so a vector still uncommitted when the seal
-- commits is waited for and then seen; and a vector writer that comes later
-- waits for the seal and reads the ciphertext row. A sealing path that only
-- INSERTs the ciphertext row is therefore covered as well, not just one that
-- also UPDATEs the evidence row. The seal in this release deletes them,
-- AFTER it blanks the evidence row (that UPDATE is what waits for an
-- in-flight vector writer). An older binary's seal does not delete them, so
-- it aborts on evidence that has a row here: the safe direction, and
-- harmless until something writes the store.
--
-- NO CLAIM-RETIREMENT CHECK, unlike 420. Evidence has no current / retired
-- state of its own, and `evidence.embedding` is kept today when its claim is
-- retired; readers exclude it through the claim's `is_current`. The store
-- keeps that rule. The retirement this file does enforce is a space's.
--
-- ===================================================================
-- 5. TENANCY: THE EVIDENCE ROW'S, NOT THE CLAIM'S
-- ===================================================================
--
-- An evidence row's `(owner_group_id, visibility)` can differ from its
-- claim's: pinned evidence stays private on a public claim (110), and
-- writer-owned evidence belongs to its writer (114). So the claim-derived
-- machinery 420 uses (074's require arm, 070's statement arm, the derived
-- list of `epigraph_propagate_tenancy`) is wrong here, and is not touched.
-- 421's and 426's form is used instead:
--
--   * `evidence_embeddings_inherit_tenancy` (BEFORE INSERT) stamps the
--     evidence row's pair over whatever the writer declared. It sorts after
--     `evidence_embeddings_guard`, so it reads the pair under the guard's
--     lock;
--   * `evidence_evidence_embeddings_inherit_tenancy` (AFTER UPDATE on
--     `evidence`) re-stamps the rows when the evidence row's pair changes,
--     by whatever path (a claim's propagation, a pin, a hide, a re-own);
--   * the owner is immutable to every other UPDATE (074's guard).
--
-- Row security is enabled and FORCEd, with 420's policies: tenancy, owner
-- delete, and 126's elevated block (an elevated session reads and never
-- writes, as on `evidence` and `claim_embeddings`). Both roles get SELECT,
-- INSERT, UPDATE and DELETE, so the table carries 166's
-- `role_agent_write_check`.
--
-- No `tenancy_backfill_progress` row: the table starts empty and every row is
-- stamped at INSERT, so there is nothing to back-fill.
--
-- ===================================================================
-- 6. DEPLOY ORDER AND UNDO
-- ===================================================================
--
-- Apply 449 BEFORE a binary of this release: its seal deletes from
-- `evidence_embeddings` and fails (42P01, the seal rolls back) without the
-- table. An older API or MCP binary runs on a database at 449 unchanged while
-- the table is empty; once it holds a row, that binary's seal of that evidence
-- is refused at COMMIT (section 4).
--
-- Rebuild and install the OPERATOR CLI with this release too. An older
-- `epigraph-operator` does not count the vectors that follow their evidence,
-- so its restrict, regroup and re-own batches, and their reversals, roll back
-- as soon as evidence they move has a vector.
--
-- Undo: docs/runbooks/449-undo.sql. Run it before 420's undo, whose
-- `embedding_spaces` this table references.
--
-- Locks, held to COMMIT: SHARE ROW EXCLUSIVE on `evidence`,
-- `evidence_encryption` and `groups` (CREATE TRIGGER, foreign keys): their
-- reads go on and their writes wait. ACCESS EXCLUSIVE on `embedding_spaces`
-- (the new column): its reads wait too, and with them every `claim_embeddings`
-- write. The timeout makes a busy table fail
-- this migration fast (re-run it) instead of queueing writes behind it. The
-- undo takes ACCESS EXCLUSIVE on all four, which blocks reads as well.
SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- 1. The first image space
-- ===================================================================
ALTER TABLE public.embedding_spaces
    ADD COLUMN holds text NOT NULL DEFAULT 'claims'
        CONSTRAINT embedding_spaces_holds_check CHECK (holds IN ('claims', 'evidence'));

COMMENT ON COLUMN public.embedding_spaces.holds IS
    'What the space''s vectors are computed from: ''claims'' or ''evidence'' (migration 449). '
    'Read this; do not infer it from where a space has rows.';

-- 420's body, with `holds` added to the immutable columns.
CREATE OR REPLACE FUNCTION public.epigraph_embedding_space_immutable()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF (NEW.id, NEW.name, NEW.provider, NEW.model, NEW.dimension, NEW.weights_hash,
        NEW.created_at, NEW.holds)
       IS DISTINCT FROM
       (OLD.id, OLD.name, OLD.provider, OLD.model, OLD.dimension, OLD.weights_hash,
        OLD.created_at, OLD.holds)
    THEN
        RAISE EXCEPTION 'epigraph embeddings: space % is immutable; register a new space '
                        'for a new model, dimension or weights', OLD.name
            USING ERRCODE = '55000';
    END IF;
    IF OLD.retired_at IS NOT NULL AND NEW.retired_at IS DISTINCT FROM OLD.retired_at THEN
        RAISE EXCEPTION 'epigraph embeddings: space % is retired, and a retirement is final',
                        OLD.name
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END $$;

INSERT INTO public.embedding_spaces (id, name, provider, model, dimension, holds) VALUES
    ('7275ad55-8832-471a-a56d-3ffe62e04846', 'jina-v4-1024', 'jina', 'jina-embeddings-v4', 1024,
     'evidence');

-- ===================================================================
-- 2. evidence_embeddings
-- ===================================================================
CREATE TABLE public.evidence_embeddings (
    evidence_id     uuid NOT NULL,
    space_id        uuid NOT NULL,
    vector          public.vector NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    owner_group_id  uuid NOT NULL,
    visibility      character varying(16) NOT NULL,
    CONSTRAINT evidence_embeddings_pkey PRIMARY KEY (evidence_id, space_id),
    CONSTRAINT evidence_embeddings_evidence_id_fkey
        FOREIGN KEY (evidence_id) REFERENCES public.evidence(id) ON DELETE CASCADE,
    CONSTRAINT evidence_embeddings_space_id_fkey
        FOREIGN KEY (space_id) REFERENCES public.embedding_spaces(id) ON DELETE RESTRICT,
    CONSTRAINT evidence_embeddings_visibility_check
        CHECK (visibility IN ('public', 'group')),
    CONSTRAINT evidence_embeddings_owner_group_fkey
        FOREIGN KEY (owner_group_id) REFERENCES public.groups(id) ON DELETE RESTRICT,
    -- ('group', world) and ('group', seed) are rows nobody can read back:
    -- both groups are memberless by design (062).
    CONSTRAINT evidence_embeddings_group_needs_real_group CHECK (
        visibility <> 'group'
        OR owner_group_id NOT IN (
             '00000000-0000-0000-0000-000000000000'::uuid,
             '00000000-0000-0000-0000-00000000dead'::uuid))
);

-- The space foreign key's RESTRICT probe, and a per-space scan.
CREATE INDEX evidence_embeddings_space_idx ON public.evidence_embeddings (space_id);

-- The image space's ANN index (section 2): cast and predicate are the
-- reader's contract.
CREATE INDEX evidence_embeddings_jina_v4_1024_hnsw ON public.evidence_embeddings
    USING hnsw ((vector::public.vector(1024)) public.vector_cosine_ops)
    WHERE space_id = '7275ad55-8832-471a-a56d-3ffe62e04846'::uuid;

COMMENT ON TABLE public.evidence_embeddings IS
    'One vector per (evidence row, embedding space) (migration 449). Carries its EVIDENCE '
    'row''s tenancy, which can differ from the claim''s. No vector for sealed evidence or in '
    'a retired space; the dimension is the space''s.';

-- ===================================================================
-- 3. The row guard
-- ===================================================================
CREATE FUNCTION public.epigraph_evidence_embedding_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_owner uuid; dim integer; retired timestamptz; kind text;
BEGIN
    IF TG_OP = 'UPDATE'
       AND (NEW.evidence_id, NEW.space_id) IS DISTINCT FROM (OLD.evidence_id, OLD.space_id) THEN
        RAISE EXCEPTION 'epigraph embeddings: an evidence_embeddings row cannot move to another '
                        'evidence row or space; delete it and insert a new one'
            USING ERRCODE = '55000';
    END IF;

    -- Who may write, before any lock: a session that may not write the
    -- evidence takes no lock on it either.
    SELECT e.owner_group_id INTO v_owner
      FROM public.evidence e WHERE e.id = NEW.evidence_id;
    IF FOUND AND (public.epigraph_bypass()
                  OR v_owner = ANY (public.epigraph_writable_groups())) IS NOT TRUE THEN
        RAISE EXCEPTION 'epigraph embeddings: evidence % is not owned by a group this session '
                        'writes; nothing was written', NEW.evidence_id
            USING ERRCODE = '42501';
    END IF;

    SELECT e.owner_group_id INTO v_owner
      FROM public.evidence e WHERE e.id = NEW.evidence_id
       FOR NO KEY UPDATE;
    IF FOUND THEN
        -- Re-checked under the lock: a re-own may have committed in between.
        IF (public.epigraph_bypass()
            OR v_owner = ANY (public.epigraph_writable_groups())) IS NOT TRUE THEN
            RAISE EXCEPTION 'epigraph embeddings: evidence % is not owned by a group this '
                            'session writes; nothing was written', NEW.evidence_id
                USING ERRCODE = '42501';
        END IF;
        IF EXISTS (SELECT 1 FROM public.evidence_encryption ee
                    WHERE ee.evidence_id = NEW.evidence_id) THEN
            RAISE EXCEPTION 'epigraph embeddings: evidence % is SEALED and cannot carry an '
                            'embedding; nothing was written', NEW.evidence_id
                USING ERRCODE = '42501';
        END IF;
    END IF;

    SELECT s.dimension, s.retired_at, s.holds INTO dim, retired, kind
      FROM public.embedding_spaces s WHERE s.id = NEW.space_id
       FOR SHARE;
    IF FOUND THEN
        IF kind <> 'evidence' THEN
            RAISE EXCEPTION 'epigraph embeddings: space % holds %, not evidence', NEW.space_id, kind
                USING ERRCODE = '23514';
        END IF;
        IF retired IS NOT NULL THEN
            RAISE EXCEPTION 'epigraph embeddings: space % is retired and takes no new vector',
                            NEW.space_id
                USING ERRCODE = '23514';
        END IF;
        IF public.vector_dims(NEW.vector) <> dim THEN
            RAISE EXCEPTION 'epigraph embeddings: a %-dimension vector does not belong in '
                            'space %, whose dimension is %',
                            public.vector_dims(NEW.vector), NEW.space_id, dim
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_evidence_embedding_guard() FROM PUBLIC;

CREATE TRIGGER evidence_embeddings_guard
    BEFORE INSERT OR UPDATE OF evidence_id, space_id, vector ON public.evidence_embeddings
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_evidence_embedding_guard();

-- ===================================================================
-- 4. The commit-time seal check
-- ===================================================================
CREATE FUNCTION public.epigraph_sealed_evidence_has_no_embeddings()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM 1 FROM public.evidence e WHERE e.id = NEW.evidence_id
       FOR NO KEY UPDATE;
    IF EXISTS (SELECT 1 FROM public.evidence_encryption ee
                WHERE ee.evidence_id = NEW.evidence_id)
       AND EXISTS (SELECT 1 FROM public.evidence_embeddings v
                    WHERE v.evidence_id = NEW.evidence_id)
    THEN
        RAISE EXCEPTION 'epigraph embeddings: evidence % was sealed with rows still in '
                        'evidence_embeddings; delete them in the sealing transaction',
                        NEW.evidence_id
            USING ERRCODE = '42501';
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_sealed_evidence_has_no_embeddings() FROM PUBLIC;

CREATE CONSTRAINT TRIGGER evidence_encryption_seal_needs_no_embeddings
    AFTER INSERT ON public.evidence_encryption
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION public.epigraph_sealed_evidence_has_no_embeddings();

-- ===================================================================
-- 5. Tenancy
-- ===================================================================
CREATE FUNCTION public.epigraph_evidence_embedding_inherit_tenancy()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    SELECT e.owner_group_id, e.visibility INTO NEW.owner_group_id, NEW.visibility
      FROM public.evidence e WHERE e.id = NEW.evidence_id;
    IF NOT FOUND THEN
        -- The foreign key's own refusal, raised here because the NOT NULL
        -- columns would otherwise answer first.
        RAISE EXCEPTION 'epigraph embeddings: evidence % does not exist', NEW.evidence_id
            USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_evidence_embedding_inherit_tenancy() FROM PUBLIC;

CREATE TRIGGER evidence_embeddings_inherit_tenancy
    BEFORE INSERT ON public.evidence_embeddings
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_evidence_embedding_inherit_tenancy();

CREATE FUNCTION public.epigraph_evidence_embeddings_follow()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE public.evidence_embeddings v
       SET owner_group_id = NEW.owner_group_id, visibility = NEW.visibility
     WHERE v.evidence_id = NEW.id
       AND (v.owner_group_id, v.visibility)
           IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_evidence_embeddings_follow() FROM PUBLIC;

-- No column list: a BEFORE trigger that rewrites the pair fires this too.
CREATE TRIGGER evidence_evidence_embeddings_inherit_tenancy
    AFTER UPDATE ON public.evidence
    FOR EACH ROW
    WHEN ((OLD.owner_group_id, OLD.visibility)
          IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility))
    EXECUTE FUNCTION public.epigraph_evidence_embeddings_follow();

CREATE TRIGGER evidence_embeddings_owner_immutable
    BEFORE UPDATE OF owner_group_id ON public.evidence_embeddings
    FOR EACH ROW
    WHEN (OLD.owner_group_id IS DISTINCT FROM NEW.owner_group_id)
    EXECUTE FUNCTION public.epigraph_owner_immutable_guard();

CREATE TRIGGER role_agent_write_check
    BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON public.evidence_embeddings
    FOR EACH STATEMENT EXECUTE FUNCTION public.epigraph_role_agent_write_check();

ALTER TABLE public.evidence_embeddings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.evidence_embeddings FORCE ROW LEVEL SECURITY;

CREATE POLICY evidence_embeddings_tenancy ON public.evidence_embeddings
    AS PERMISSIVE FOR ALL TO PUBLIC
    USING (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR visibility = 'public'
        OR owner_group_id = ANY ((SELECT public.epigraph_session_groups())::uuid[]))
    WITH CHECK (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[]));

CREATE POLICY evidence_embeddings_delete_owner ON public.evidence_embeddings
    AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[]));

-- 126's elevated-session block, as on `claim_embeddings`.
CREATE POLICY evidence_embeddings_elevated_read ON public.evidence_embeddings
    AS PERMISSIVE FOR SELECT TO epigraph_app
    USING ((SELECT public.epigraph_is_elevated()));
CREATE POLICY evidence_embeddings_elevated_no_insert ON public.evidence_embeddings
    AS RESTRICTIVE FOR INSERT TO epigraph_app
    WITH CHECK (NOT (SELECT public.epigraph_is_elevated()));
CREATE POLICY evidence_embeddings_elevated_no_update ON public.evidence_embeddings
    AS RESTRICTIVE FOR UPDATE TO epigraph_app
    USING (NOT (SELECT public.epigraph_is_elevated()));
CREATE POLICY evidence_embeddings_elevated_no_delete ON public.evidence_embeddings
    AS RESTRICTIVE FOR DELETE TO epigraph_app
    USING (NOT (SELECT public.epigraph_is_elevated()));

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON public.evidence_embeddings '
                'TO epigraph_app';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON public.evidence_embeddings '
                'TO epigraph_maintenance';
    END IF;
END $$;

-- ===================================================================
-- 6. OWNERSHIP (074 section 6's guarded form)
-- ===================================================================
-- The definers read and write FORCEd tables (`evidence`,
-- `evidence_encryption`, `evidence_embeddings`); owned by
-- `epigraph_maintenance` they are admitted by the policies'
-- `epigraph_definer_bypass()` disjunct. Without the role they stay owned by
-- the migration runner (a superuser on every deployment).
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_evidence_embedding_guard() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_sealed_evidence_has_no_embeddings() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_evidence_embedding_inherit_tenancy() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_evidence_embeddings_follow() '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 449 definer '
                     'bodies stay owned by the migration runner.';
    END IF;
END $$;

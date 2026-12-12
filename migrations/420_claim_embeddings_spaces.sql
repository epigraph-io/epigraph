-- 420: a per-space vector store for claims: `embedding_spaces` (the registry)
-- and `claim_embeddings(claim_id, space_id, vector)` (backlog 19eebcc5; design
-- note docs/architecture/embedding-spaces.md, backlog a5589fe9, option (a),
-- step 2 of its migration path).
--
-- ===================================================================
-- 0. WHY
-- ===================================================================
--
-- Every vector EpiGraph stores lives in a fixed-dimension column of the row it
-- describes (`claims.embedding`, 1536; `claims.embedding_3072`, 3072), and each
-- column belongs to one external provider's model. A second model (a local
-- one, for deployments that must not send claim text to a third party) embeds
-- into a different vector space, and cosine similarity across two spaces means
-- nothing. The design note chooses one row per (claim, space) plus a registry
-- of spaces, so a reader always names the space it searches.
--
-- This file adds the two tables, their guards and their tenancy, and nothing
-- else. No writer or reader uses them yet: the copy of the existing columns,
-- dual-write, and moving the readers are later steps (3 and 4 of the note's
-- path), and so is a seal or retirement path that deletes rows here (section
-- 4 below says what that means until then).
--
-- ===================================================================
-- 1. THE REGISTRY: embedding_spaces
-- ===================================================================
--
-- One row per space: a provider's model at one dimension. A space is
-- immutable: a new model, dimension or set of weights is a new row, so a
-- vector's space never changes meaning under it. The only admitted UPDATE is
-- stamping `retired_at` once (a trigger refuses every other change, and
-- un-retiring). `weights_hash` is required for a local model, whose provider
-- must refuse to start on weights that do not hash to it, and NULL for an API
-- model. Global, not tenant data: no `claim_id`, no tenancy columns, no row
-- security. The application role reads it and nothing else; the maintenance
-- role registers a space and retires one. Nothing deletes a space: the
-- foreign key from `claim_embeddings` refuses it while a vector names it.
--
-- Seeded with the two spaces today's columns hold (the note's step 1):
-- `openai-3-small-1536` (`claims.embedding`) and `openai-3-large-3072`
-- (`claims.embedding_3072`). Their ids are fixed here so every deployment
-- names the same space by the same id, which a per-space partial index needs.
--
-- ===================================================================
-- 2. THE STORE: claim_embeddings
-- ===================================================================
--
-- `vector` is untyped: the dimension is the space's. pgvector stores mixed
-- dimensions in one untyped column but indexes one dimension per index, so
-- each space gets a partial expression index. This file creates the one for
-- the 1536 space; a reader must repeat its cast and `space_id` predicate
-- exactly or the planner cannot use it. HNSW indexes `vector` up to 2,000
-- dimensions, so the 3072 space stays unindexed, as 027's columns are; it
-- would index as `halfvec(3072)` when an online reader needs it.
--
-- ===================================================================
-- 3. THE ROW GUARD (BEFORE INSERT OR UPDATE OF claim_id, space_id, vector)
-- ===================================================================
--
-- FIRST, WHO MAY WRITE. A row is refused, 42501, unless the session is a
-- maintenance session (`epigraph_bypass()`, by `session_user`) or the claim's
-- owner group is in the session's writable set. That is the rule
-- `claims_tenancy`'s WITH CHECK holds an application session's
-- `UPDATE claims SET embedding` to today (392's operator-team arm does not
-- admit a vector change: its claims guard refuses any column outside its
-- list). The table's own WITH CHECK is not enough: it judges the DECLARED
-- `owner_group_id`, which 074's arm keeps when both columns are given, and
-- 070's statement arm then re-stamps the row to the claim's real group, so a
-- writer in group G declaring G could otherwise place a vector on group H's
-- claim. This check runs before the state checks below, and its refusal
-- names no state, so a writer learns nothing about a claim it may not write
-- beyond what the foreign key already says (that it exists). Row security's
-- WITH CHECK runs only after every BEFORE trigger, so a policy alone could
-- not keep the state refusals below from answering first.
-- `epigraph_definer_bypass()` is NOT consulted: inside this definer
-- `current_user` is the owner, so it would always be true. A SECURITY
-- DEFINER writer is therefore held to its calling session's writable set,
-- which is stricter than the column (a definer's `UPDATE claims` passes
-- `claims_tenancy`); a writer acting for a group it does not write runs as
-- a maintenance session.
--
-- Then the per-space form of the rules the vector columns keep today:
--
--   * a SEALED claim carries no vector (212): refused, 42501, when the claim
--     has a `claim_encryption` row;
--   * a NON-CURRENT claim carries no vector (`chk_deprecated_no_embedding`,
--     052/144): refused, 23514, when the claim's `is_current` is false. NULL
--     is admitted, as that CHECK admits it;
--   * a vector has its space's dimension: refused, 23514, otherwise;
--   * a RETIRED space takes no new vector: refused, 23514.
--
-- A claim or space that does not exist is left to the foreign keys (23503).
-- An UPDATE that names none of the three columns (the tenancy triggers'
-- re-own) does not fire the guard.
--
-- LOCKS. The claim row is locked FOR NO KEY UPDATE, and the space row FOR
-- SHARE, before they are read. Without a lock a retirement or a seal that
-- commits while this INSERT is in flight is invisible to both sides: the
-- INSERT read the claim as current, and the retiring transaction's
-- COMMIT-time check (section 4) cannot see the uncommitted vector row. Both
-- locks conflict with the retiring or sealing UPDATE of the row (the seal
-- writes the claim row in the same transaction), so whichever comes second
-- waits for the first and then reads its committed result.
--
-- WHY NOT FOR SHARE ON THE CLAIM (227's reason). Two writers of the SAME
-- (claim, space) could both hold FOR SHARE: the second then waits on the
-- first's uncommitted primary-key entry (a re-embed's `ON CONFLICT ... DO
-- UPDATE`), and if the first then UPDATEs the claim row (a dual-write of
-- `claims.embedding`), it waits on the second's share lock: a deadlock.
-- FOR NO KEY UPDATE is the lock that UPDATE takes anyway, so the second
-- writer waits in this guard until the first commits. It still does not
-- conflict with the KEY SHARE a foreign-key check takes. The cost: writers
-- of one claim serialize, and a writer that locks several claims in one
-- transaction must take them in `claim_id` order, as the privatization seal
-- does, or two such writers can deadlock each other.
--
-- WHY FOR SHARE ON THE SPACE. Every vector of a space locks the same space
-- row, so FOR NO KEY UPDATE there would serialize every writer of the space,
-- across all claims. Only a retirement UPDATEs a space row (a maintenance
-- act, never inside a writer's transaction), so the share lock cannot build
-- the cycle above.
--
-- SECURITY DEFINER for 212's reason: `claim_encryption` and `claims` are
-- FORCEd, and an INVOKER body would read them through the writing session's
-- policy, failing OPEN on a sealed claim of a group the writer is not in. On
-- 172's form: `SET search_path = pg_catalog, pg_temp`, every `public` object
-- qualified, EXECUTE revoked from PUBLIC, owned by `epigraph_maintenance`.
--
-- ===================================================================
-- 4. THE COMMIT-TIME CHECKS (deferred constraint triggers)
-- ===================================================================
--
-- A CHECK on `claims` cannot read another table, so the two transitions that
-- must leave no row behind are checked at COMMIT, as 375 does:
--
--   * `claims_retire_needs_no_embeddings`: a claim UPDATEd from current to
--     not current must have no `claim_embeddings` row when the transaction
--     commits (23514). The retiring path deletes them in its own transaction.
--   * `claim_encryption_seal_needs_no_embeddings`: a claim that gains a
--     `claim_encryption` row must have no `claim_embeddings` row when the
--     transaction commits (42501). The seal deletes them in its own
--     transaction.
--
-- Each re-reads the state at COMMIT (the claim may be current again, the
-- encryption row may be gone), so only the committed outcome is judged.
--
-- FAIL-CLOSED UNTIL THE PATHS EXIST. No retirement or seal path deletes rows
-- here yet. Today that is harmless: nothing writes `claim_embeddings`, so a
-- claim never has a row to leave behind. The first writer (step 3) must land
-- with, or after, the deleting statement in every retirement path (CLAUDE.md,
-- "Cleanup paths") and in the seal; otherwise retiring or sealing an embedded
-- claim aborts, which is the safe direction.
--
-- Cost: one primary-key probe of `claim_embeddings` per retired or sealed
-- claim, at COMMIT.
--
-- ===================================================================
-- 5. TENANCY (tier A, claim-derived; the same objects as
--    `claim_cluster_membership`)
-- ===================================================================
--
-- A row is a projection of its claim, so it carries the claim's
-- `(owner_group_id, visibility)`: 074's `require_tenancy` arm inherits the
-- pair on INSERT, 070's statement arm re-syncs it, `epigraph_propagate_tenancy`
-- (re-stated below with `claim_embeddings` added to its derived list, and
-- nothing else changed) moves it with a re-owned claim, and the owner is
-- immutable to every other UPDATE. Row security is enabled and FORCEd, with
-- the read / write / owner-delete policies and 126's elevated-session block.
-- Both roles get SELECT, INSERT, UPDATE and DELETE (a writer stores and
-- replaces vectors, the retirement and seal paths delete them), so the table
-- carries 166's `role_agent_write_check`.
--
-- ===================================================================
-- 6. DEPLOY ORDER AND UNDO
-- ===================================================================
--
-- No binary reads or writes either table, so 420 can be applied before or
-- after any binary. The binaries that list tier-A tables (`epigraph-operator`
-- re-own and restrict, `tenancy_backfill`, the API's boot-time trigger check)
-- name `claim_embeddings` from this release; the API's check is gated on
-- this migration's marker function, so an older database still boots.
--
-- Undo: docs/runbooks/420-undo.sql (drops both tables and every object this
-- file adds, and restores 405's propagate body).
--
-- Lock: CREATE TRIGGER takes SHARE ROW EXCLUSIVE on `claims` and
-- `claim_encryption`, and CREATE OR REPLACE of the propagate body is
-- catalog-only. The timeout makes a busy table fail this migration fast
-- (re-run it) instead of queueing every claim write behind it.
SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- GUARD: re-state only the propagate body this file was written from (405's)
-- ===================================================================
DO $$
DECLARE v_prop text;
BEGIN
    SELECT md5(p.prosrc) INTO v_prop FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_propagate_tenancy()');
    IF v_prop IS DISTINCT FROM 'b9fb73c524f1b5f8a0618b6ed70a96e3' THEN
        RAISE EXCEPTION '420: epigraph_propagate_tenancy (prosrc md5 %) is not the body 420 '
                        'builds on (405''s). Another migration re-bodied it; nothing was changed',
                        COALESCE(v_prop, '(absent)')
              USING ERRCODE = '55000',
                    HINT = 'Re-state the MERGED body in a later migration instead.';
    END IF;
END $$;

-- ===================================================================
-- 1. embedding_spaces
-- ===================================================================
CREATE TABLE public.embedding_spaces (
    id            uuid PRIMARY KEY,
    name          text NOT NULL UNIQUE,
    provider      text NOT NULL,
    model         text NOT NULL,
    dimension     integer NOT NULL,
    weights_hash  text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    retired_at    timestamptz,
    CONSTRAINT embedding_spaces_provider_check
        CHECK (provider IN ('openai', 'jina', 'local')),
    CONSTRAINT embedding_spaces_dimension_check CHECK (dimension > 0),
    CONSTRAINT embedding_spaces_local_needs_weights_hash
        CHECK ((provider = 'local') = (weights_hash IS NOT NULL))
);

CREATE FUNCTION public.epigraph_embedding_space_immutable()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF (NEW.id, NEW.name, NEW.provider, NEW.model, NEW.dimension, NEW.weights_hash,
        NEW.created_at)
       IS DISTINCT FROM
       (OLD.id, OLD.name, OLD.provider, OLD.model, OLD.dimension, OLD.weights_hash,
        OLD.created_at)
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
REVOKE EXECUTE ON FUNCTION public.epigraph_embedding_space_immutable() FROM PUBLIC;

CREATE TRIGGER embedding_spaces_immutable
    BEFORE UPDATE ON public.embedding_spaces
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_embedding_space_immutable();

INSERT INTO public.embedding_spaces (id, name, provider, model, dimension) VALUES
    ('0d01ec9b-2228-46e1-a944-7325d8df81e0', 'openai-3-small-1536', 'openai',
     'text-embedding-3-small', 1536),
    ('3735b46e-f842-40d4-812a-5d3608054344', 'openai-3-large-3072', 'openai',
     'text-embedding-3-large', 3072);

COMMENT ON TABLE public.embedding_spaces IS
    'One row per embedding space (migration 420): a provider''s model at one dimension. '
    'Immutable except a one-time retired_at stamp. Global, not tenant data.';

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE ALL ON public.embedding_spaces FROM epigraph_app';
        EXECUTE 'GRANT SELECT ON public.embedding_spaces TO epigraph_app';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'REVOKE ALL ON public.embedding_spaces FROM epigraph_maintenance';
        EXECUTE 'GRANT SELECT, INSERT ON public.embedding_spaces TO epigraph_maintenance';
        EXECUTE 'GRANT UPDATE (retired_at) ON public.embedding_spaces TO epigraph_maintenance';
    END IF;
END $$;

-- ===================================================================
-- 2. claim_embeddings
-- ===================================================================
CREATE TABLE public.claim_embeddings (
    claim_id        uuid NOT NULL,
    space_id        uuid NOT NULL,
    vector          public.vector NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    owner_group_id  uuid NOT NULL,
    visibility      character varying(16) NOT NULL,
    CONSTRAINT claim_embeddings_pkey PRIMARY KEY (claim_id, space_id),
    CONSTRAINT claim_embeddings_claim_id_fkey
        FOREIGN KEY (claim_id) REFERENCES public.claims(id) ON DELETE CASCADE,
    CONSTRAINT claim_embeddings_space_id_fkey
        FOREIGN KEY (space_id) REFERENCES public.embedding_spaces(id) ON DELETE RESTRICT,
    CONSTRAINT claim_embeddings_visibility_check
        CHECK (visibility IN ('public', 'group')),
    CONSTRAINT claim_embeddings_owner_group_fkey
        FOREIGN KEY (owner_group_id) REFERENCES public.groups(id) ON DELETE RESTRICT,
    -- ('group', world) and ('group', seed) are rows nobody can read back:
    -- both groups are memberless by design (062).
    CONSTRAINT claim_embeddings_group_needs_real_group CHECK (
        visibility <> 'group'
        OR owner_group_id NOT IN (
             '00000000-0000-0000-0000-000000000000'::uuid,
             '00000000-0000-0000-0000-00000000dead'::uuid))
);

-- The space foreign key's RESTRICT probe, and a per-space scan.
CREATE INDEX claim_embeddings_space_idx ON public.claim_embeddings (space_id);

-- The 1536 space's ANN index (section 2): cast and predicate are the reader's
-- contract.
CREATE INDEX claim_embeddings_openai_3_small_1536_hnsw ON public.claim_embeddings
    USING hnsw ((vector::public.vector(1536)) public.vector_cosine_ops)
    WHERE space_id = '0d01ec9b-2228-46e1-a944-7325d8df81e0'::uuid;

COMMENT ON TABLE public.claim_embeddings IS
    'One vector per (claim, embedding space) (migration 420). Tier-A claim-derived: '
    'carries its claim''s tenancy. No vector for a sealed or non-current claim, or in a '
    'retired space; the dimension is the space''s.';

-- ===================================================================
-- 3. The row guard
-- ===================================================================
CREATE FUNCTION public.epigraph_claim_embedding_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE cur boolean; v_owner uuid; dim integer; retired timestamptz;
BEGIN
    -- Who may write, before any lock: a session that may not write the claim
    -- takes no lock on it either.
    SELECT c.owner_group_id INTO v_owner
      FROM public.claims c WHERE c.id = NEW.claim_id;
    IF FOUND AND (public.epigraph_bypass()
                  OR v_owner = ANY (public.epigraph_writable_groups())) IS NOT TRUE THEN
        RAISE EXCEPTION 'epigraph embeddings: claim % is not owned by a group this session '
                        'writes; nothing was written', NEW.claim_id
            USING ERRCODE = '42501';
    END IF;

    SELECT c.is_current, c.owner_group_id INTO cur, v_owner
      FROM public.claims c WHERE c.id = NEW.claim_id
       FOR NO KEY UPDATE;
    IF FOUND THEN
        -- Re-checked under the lock: a re-own may have committed in between.
        IF (public.epigraph_bypass()
            OR v_owner = ANY (public.epigraph_writable_groups())) IS NOT TRUE THEN
            RAISE EXCEPTION 'epigraph embeddings: claim % is not owned by a group this session '
                            'writes; nothing was written', NEW.claim_id
                USING ERRCODE = '42501';
        END IF;
        IF EXISTS (SELECT 1 FROM public.claim_encryption ce WHERE ce.claim_id = NEW.claim_id) THEN
            RAISE EXCEPTION 'epigraph embeddings: claim % is SEALED and cannot carry an '
                            'embedding; nothing was written', NEW.claim_id
                USING ERRCODE = '42501';
        END IF;
        IF cur IS FALSE THEN
            RAISE EXCEPTION 'epigraph embeddings: claim % is not current and cannot carry an '
                            'embedding; nothing was written', NEW.claim_id
                USING ERRCODE = '23514';
        END IF;
    END IF;

    SELECT s.dimension, s.retired_at INTO dim, retired
      FROM public.embedding_spaces s WHERE s.id = NEW.space_id
       FOR SHARE;
    IF FOUND THEN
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
REVOKE EXECUTE ON FUNCTION public.epigraph_claim_embedding_guard() FROM PUBLIC;

CREATE TRIGGER claim_embeddings_guard
    BEFORE INSERT OR UPDATE OF claim_id, space_id, vector ON public.claim_embeddings
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_claim_embedding_guard();

-- ===================================================================
-- 4. The commit-time checks
-- ===================================================================
CREATE FUNCTION public.epigraph_retired_claim_has_no_embeddings()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.claims c WHERE c.id = NEW.id AND c.is_current IS FALSE)
       AND EXISTS (SELECT 1 FROM public.claim_embeddings e WHERE e.claim_id = NEW.id)
    THEN
        RAISE EXCEPTION 'epigraph embeddings: claim % was retired with rows still in '
                        'claim_embeddings; delete them in the retiring transaction', NEW.id
            USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_retired_claim_has_no_embeddings() FROM PUBLIC;

CREATE CONSTRAINT TRIGGER claims_retire_needs_no_embeddings
    AFTER UPDATE OF is_current ON public.claims
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    WHEN (NEW.is_current IS FALSE AND OLD.is_current IS DISTINCT FROM NEW.is_current)
    EXECUTE FUNCTION public.epigraph_retired_claim_has_no_embeddings();

CREATE FUNCTION public.epigraph_sealed_claim_has_no_embeddings()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.claim_encryption ce WHERE ce.claim_id = NEW.claim_id)
       AND EXISTS (SELECT 1 FROM public.claim_embeddings e WHERE e.claim_id = NEW.claim_id)
    THEN
        RAISE EXCEPTION 'epigraph embeddings: claim % was sealed with rows still in '
                        'claim_embeddings; delete them in the sealing transaction', NEW.claim_id
            USING ERRCODE = '42501';
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_sealed_claim_has_no_embeddings() FROM PUBLIC;

CREATE CONSTRAINT TRIGGER claim_encryption_seal_needs_no_embeddings
    AFTER INSERT ON public.claim_encryption
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION public.epigraph_sealed_claim_has_no_embeddings();

-- ===================================================================
-- 5. Tenancy (claim_cluster_membership's objects)
-- ===================================================================
CREATE TRIGGER claim_embeddings_require_tenancy
    BEFORE INSERT ON public.claim_embeddings
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_derived_require_tenancy();

CREATE TRIGGER claim_embeddings_inherit_tenancy
    AFTER INSERT ON public.claim_embeddings
    REFERENCING NEW TABLE AS newrows
    FOR EACH STATEMENT EXECUTE FUNCTION public.epigraph_inherit_tenancy_stmt();

CREATE TRIGGER claim_embeddings_owner_immutable
    BEFORE UPDATE OF owner_group_id ON public.claim_embeddings
    FOR EACH ROW
    WHEN (OLD.owner_group_id IS DISTINCT FROM NEW.owner_group_id)
    EXECUTE FUNCTION public.epigraph_owner_immutable_guard();

CREATE TRIGGER role_agent_write_check
    BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON public.claim_embeddings
    FOR EACH STATEMENT EXECUTE FUNCTION public.epigraph_role_agent_write_check();

ALTER TABLE public.claim_embeddings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.claim_embeddings FORCE ROW LEVEL SECURITY;

CREATE POLICY claim_embeddings_tenancy ON public.claim_embeddings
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

CREATE POLICY claim_embeddings_delete_owner ON public.claim_embeddings
    AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[]));

-- 126's T-DER block.
CREATE POLICY claim_embeddings_elevated_read ON public.claim_embeddings
    AS PERMISSIVE FOR SELECT TO epigraph_app
    USING ((SELECT public.epigraph_is_elevated()));
CREATE POLICY claim_embeddings_elevated_no_insert ON public.claim_embeddings
    AS RESTRICTIVE FOR INSERT TO epigraph_app
    WITH CHECK (NOT (SELECT public.epigraph_is_elevated()));
CREATE POLICY claim_embeddings_elevated_no_update ON public.claim_embeddings
    AS RESTRICTIVE FOR UPDATE TO epigraph_app
    USING (NOT (SELECT public.epigraph_is_elevated()));
CREATE POLICY claim_embeddings_elevated_no_delete ON public.claim_embeddings
    AS RESTRICTIVE FOR DELETE TO epigraph_app
    USING (NOT (SELECT public.epigraph_is_elevated()));

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON public.claim_embeddings TO epigraph_app';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON public.claim_embeddings '
                'TO epigraph_maintenance';
    END IF;
END $$;

-- 062's register of tier-A entities.
INSERT INTO public.tenancy_backfill_progress (entity) VALUES ('claim_embeddings')
ON CONFLICT (entity) DO NOTHING;

-- ===================================================================
-- 6. Re-tenant: 405's epigraph_propagate_tenancy, `claim_embeddings` added to
--    the derived list (the only change)
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_propagate_tenancy() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp AS $$
DECLARE t text; expected bigint; actual bigint; pin_skip text;
        derived text[] := ARRAY[
          'triples','entity_mentions','claim_versions','mass_functions',
          'ds_combined_beliefs','ds_bayesian_divergence','claim_frames',
          'evidence',
          'challenges','reasoning_traces','experiment_triples',
          'experiment_entity_mentions','claim_clusters','claim_cluster_membership',
          'claim_neighborhood_membership','claim_signature_revocations',
          'claim_embeddings'];
        writer_tables text[] := ARRAY['evidence','mass_functions','reasoning_traces'];
BEGIN
    -- The firing gate. MUST stay ahead of the assertion below.
    IF NOT EXISTS (
        SELECT 1 FROM changed ch JOIN prev p ON p.id = ch.id
         WHERE (ch.owner_group_id, ch.visibility)
               IS DISTINCT FROM (p.owner_group_id, p.visibility))
    THEN RETURN NULL; END IF;

    IF NOT public.epigraph_definer_bypass() THEN
        RAISE EXCEPTION 'epigraph tenancy: propagation requires a maintenance-role '
                        'owner; refusing to run RLS-filtered' USING ERRCODE = '42501';
    END IF;
    FOREACH t IN ARRAY derived LOOP
        -- 110: a PINNED evidence row is left to the statement after the loop.
        -- (An IF, not a conditional expression: `tenancy_triggers.rs` counts
        -- this body's conditional expressions to pin the edges meet at three.)
        IF t = 'evidence' THEN
            pin_skip := ' AND NOT EXISTS (SELECT 1 FROM public.evidence_visibility_pins vp'
                        ' WHERE vp.evidence_id = d.id)';
        ELSE
            pin_skip := '';
        END IF;
        -- 114: a WRITER-OWNED row is left to the statement after the loop.
        IF t = ANY (writer_tables) THEN
            pin_skip := pin_skip || ' AND NOT d.writer_owned';
        END IF;
        -- 168 (R-CH1): an OUTSIDER's challenge is the challenger's, and it
        -- never follows the claim, so it is not in `writer_tables` and the
        -- narrowing statement after the loop does not re-own it either.
        IF t = 'challenges' THEN
            pin_skip := pin_skip || ' AND NOT d.writer_owned';
        END IF;
        EXECUTE format(
          'SELECT count(*) FROM %I d JOIN changed ch ON ch.id = d.claim_id
             WHERE (d.owner_group_id, d.visibility)
                   IS DISTINCT FROM (ch.owner_group_id, ch.visibility)', t) || pin_skip
          INTO expected;
        EXECUTE format(
          'UPDATE %I d SET owner_group_id = ch.owner_group_id, visibility = ch.visibility
             FROM changed ch
            WHERE ch.id = d.claim_id
              AND (d.owner_group_id, d.visibility)
                  IS DISTINCT FROM (ch.owner_group_id, ch.visibility)', t) || pin_skip;
        GET DIAGNOSTICS actual = ROW_COUNT;
        IF actual <> expected THEN
            RAISE EXCEPTION 'epigraph tenancy: propagation to % updated % of % rows '
                            '(RLS filtered?)', t, actual, expected;
        END IF;
    END LOOP;
    -- 110: PINNED evidence. Never widened, owner never changed.
    SELECT count(*) INTO expected
      FROM public.evidence d
      JOIN changed ch ON ch.id = d.claim_id
      JOIN public.evidence_visibility_pins vp ON vp.evidence_id = d.id
     WHERE d.visibility IS DISTINCT FROM 'group'::character varying(16);
    IF expected > 0 THEN
        UPDATE public.evidence d
           SET visibility = 'group'::character varying(16)
          FROM changed ch, public.evidence_visibility_pins vp
         WHERE ch.id = d.claim_id
           AND vp.evidence_id = d.id
           AND d.visibility IS DISTINCT FROM 'group'::character varying(16);
        GET DIAGNOSTICS actual = ROW_COUNT;
        IF actual <> expected THEN
            RAISE EXCEPTION 'epigraph tenancy: propagation to pinned evidence updated % '
                            'of % rows (RLS filtered?)', actual, expected;
        END IF;
    END IF;
    -- 114: WRITER-OWNED rows. While the claim stays public they are left
    -- alone: their owner is the writer's whoever the claim moves to, and their
    -- visibility is already the claim's (or narrower, for pinned evidence).
    -- When the claim NARROWS to non-public they become the claim's: owner and
    -- visibility follow the claim and the flag is cleared (review finding W5).
    -- Keeping the writer as owner there would leave rows about a private claim
    -- readable by the writer's group and hidden from the claim's own owner,
    -- which is sequestering evidence from the one party who now holds the
    -- claim; privatization's seal already encrypts every evidence row of the
    -- claim with the claim group's key, the writer's included. Pinned evidence
    -- is re-owned too (its visibility is 'group' either way, set above).
    -- Issued only when a count finds a row to change.
    FOREACH t IN ARRAY writer_tables LOOP
        EXECUTE format(
          'SELECT count(*) FROM %I d JOIN changed ch ON ch.id = d.claim_id
             WHERE d.writer_owned
               AND ch.visibility IS DISTINCT FROM ''public''', t)
          INTO expected;
        IF expected > 0 THEN
            EXECUTE format(
              'UPDATE %I d SET owner_group_id = ch.owner_group_id,
                               visibility     = ch.visibility,
                               writer_owned   = false
                 FROM changed ch
                WHERE ch.id = d.claim_id
                  AND d.writer_owned
                  AND ch.visibility IS DISTINCT FROM ''public''', t);
            GET DIAGNOSTICS actual = ROW_COUNT;
            IF actual <> expected THEN
                RAISE EXCEPTION 'epigraph tenancy: propagation to writer-owned % updated % '
                                'of % rows (RLS filtered?)', t, actual, expected;
            END IF;
        END IF;
    END LOOP;
    -- 354: the fragment arm (089, 218) went with the tables it wrote.
    -- Edges are the MEET of their (possibly changed) endpoints, recomputed from
    -- BOTH endpoints (072's header). 122 (OB6): the edges touching the batch
    -- are found by two equi-joins (source side, target side) instead of one OR
    -- join, and each endpoint's tenancy is read by a join, not by one
    -- `epigraph_node_tenancy` call per endpoint; same edges, same meet.
    -- 219: a `workflow` endpoint is met with its OWN row (183's columns), as
    -- `epigraph_node_tenancy` now meets it.
    -- 246: so is a `paper` endpoint (246's columns).
    -- 258: so is a `frame`, `context`, `perspective` or `community` endpoint
    -- (062's columns on the four registries).
    -- 405: so is a group author node at an `agent` endpoint (its
    -- `scope_group_id`); an unscoped agent joins nothing and stays public.
    -- 284: a DECLARED edge (260's record) only narrows: `mm` is the meet, and
    -- `epigraph_edge_declared_meet` gives a declared edge the meet intersected
    -- with its declaration (the privatization re-meet's rule) and a derived
    -- edge the meet itself. `m.v` stays the MEET's visibility, so the
    -- statement still writes only where the meet is `group`.
    UPDATE public.edges e
       SET owner_group_id    = m.g,
           visibility        = m.v,
           co_owner_group_id = m.co
      FROM (
        SELECT mm.id, d.g, mm.v, d.co
          FROM (
        SELECT DISTINCT e2.id, e2.dg, e2.dco,
               CASE WHEN s.v = 'public' AND t.v = 'public'
                         THEN '00000000-0000-0000-0000-000000000000'::uuid
                    WHEN s.v = 'public' THEN t.g
                    WHEN t.v = 'public' THEN s.g
                    ELSE s.g END AS g,
               CASE WHEN s.v = 'public' AND t.v = 'public'
                         THEN 'public'::character varying(16)
                    ELSE 'group'::character varying(16) END AS v,
               CASE WHEN s.v = 'group' AND t.v = 'group' AND s.g <> t.g
                         THEN t.g
                    ELSE NULL END AS co
          FROM (SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM public.edges x
                  JOIN changed ch ON x.source_id = ch.id AND x.source_type = 'claim'
                UNION
                SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM public.edges x
                  JOIN changed ch ON x.target_id = ch.id AND x.target_type = 'claim') e2
          LEFT JOIN public.claims   sc ON e2.source_type = 'claim'    AND sc.id = e2.source_id
          LEFT JOIN public.evidence se ON e2.source_type = 'evidence' AND se.id = e2.source_id
          LEFT JOIN public.workflows sw ON e2.source_type = 'workflow' AND sw.id = e2.source_id
          LEFT JOIN public.papers    sa ON e2.source_type = 'paper'    AND sa.id = e2.source_id
          LEFT JOIN public.frames       sf ON e2.source_type = 'frame'       AND sf.id = e2.source_id
          LEFT JOIN public.contexts     sx ON e2.source_type = 'context'     AND sx.id = e2.source_id
          LEFT JOIN public.perspectives sp ON e2.source_type = 'perspective' AND sp.id = e2.source_id
          LEFT JOIN public.communities  sm ON e2.source_type = 'community'   AND sm.id = e2.source_id
          LEFT JOIN (SELECT ag.id, ag.scope_group_id AS owner_group_id,
                            'group'::character varying(16) AS visibility
                       FROM public.agents ag WHERE ag.scope_group_id IS NOT NULL) sn
                 ON e2.source_type = 'agent' AND sn.id = e2.source_id
          LEFT JOIN public.claims   tc ON e2.target_type = 'claim'    AND tc.id = e2.target_id
          LEFT JOIN public.evidence te ON e2.target_type = 'evidence' AND te.id = e2.target_id
          LEFT JOIN public.workflows tw ON e2.target_type = 'workflow' AND tw.id = e2.target_id
          LEFT JOIN public.papers    ta ON e2.target_type = 'paper'    AND ta.id = e2.target_id
          LEFT JOIN public.frames       tf ON e2.target_type = 'frame'       AND tf.id = e2.target_id
          LEFT JOIN public.contexts     tx ON e2.target_type = 'context'     AND tx.id = e2.target_id
          LEFT JOIN public.perspectives tp ON e2.target_type = 'perspective' AND tp.id = e2.target_id
          LEFT JOIN public.communities  tm ON e2.target_type = 'community'   AND tm.id = e2.target_id
          LEFT JOIN (SELECT ag.id, ag.scope_group_id AS owner_group_id,
                            'group'::character varying(16) AS visibility
                       FROM public.agents ag WHERE ag.scope_group_id IS NOT NULL) tn
                 ON e2.target_type = 'agent' AND tn.id = e2.target_id
          CROSS JOIN LATERAL (
            SELECT COALESCE(sc.owner_group_id, se.owner_group_id, sw.owner_group_id,
                            sa.owner_group_id, sf.owner_group_id, sx.owner_group_id, sp.owner_group_id,
                            sm.owner_group_id, sn.owner_group_id,
                            '00000000-0000-0000-0000-000000000000'::uuid) AS g,
                   COALESCE(sc.visibility, se.visibility, sw.visibility,
                            sa.visibility, sf.visibility, sx.visibility, sp.visibility, sm.visibility,
                            sn.visibility,
                            'public'::character varying(16)) AS v) s
          CROSS JOIN LATERAL (
            SELECT COALESCE(tc.owner_group_id, te.owner_group_id, tw.owner_group_id,
                            ta.owner_group_id, tf.owner_group_id, tx.owner_group_id, tp.owner_group_id,
                            tm.owner_group_id, tn.owner_group_id,
                            '00000000-0000-0000-0000-000000000000'::uuid) AS g,
                   COALESCE(tc.visibility, te.visibility, tw.visibility,
                            ta.visibility, tf.visibility, tx.visibility, tp.visibility, tm.visibility,
                            tn.visibility,
                            'public'::character varying(16)) AS v) t
          ) mm
          CROSS JOIN LATERAL public.epigraph_edge_declared_meet(mm.dg, mm.dco, mm.v, mm.g, mm.co) d
      ) m
     WHERE e.id = m.id
       AND m.g IS NOT NULL
       AND m.v = 'group'
       AND NOT (e.visibility = 'group' AND m.v = 'public')
       AND (e.owner_group_id, e.visibility, e.co_owner_group_id)
           IS DISTINCT FROM (m.g, m.v, m.co);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_propagate_tenancy() FROM PUBLIC;

-- ===================================================================
-- 7. OWNERSHIP (074 section 6's guarded form)
-- ===================================================================
-- The definers read FORCEd tables (`claims`, `claim_encryption`,
-- `claim_embeddings`); owned by `epigraph_maintenance` they are admitted by
-- the policies' `epigraph_definer_bypass()` disjunct. Without the role they
-- stay owned by the migration runner (a superuser on every deployment).
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_claim_embedding_guard() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_retired_claim_has_no_embeddings() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_sealed_claim_has_no_embeddings() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_propagate_tenancy() OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 420 definer '
                     'bodies stay owned by the migration runner.';
    END IF;
END $$;

-- 376: audited operator corrections of a `papers` row: its document key
-- (DOI), the mark that a key could not be resolved (backlog 8173292a), and
-- its title and journal (backlog 3be6b9f1).
--
-- ===================================================================
-- 0. WHY
-- ===================================================================
--
-- A `papers` row is found by its document key (`papers.doi`, a bare DOI or
-- another canonical key: `PaperRepository::get_or_create`,
-- `canonical_document_key`). A row ingested under a wrong key has no audited
-- correction path. 255 took UPDATE of `doi` away from the application role
-- (a licensed row moved onto another DOI makes that DOI read as open), so
-- the only remaining route is a hand-written UPDATE on the maintenance DSN,
-- with no record of what the key was, who changed it or why. The same holds
-- for a key nobody can resolve: there is nowhere to say so. A wrong title or
-- journal can be rewritten (the application role keeps UPDATE on both, 255),
-- but never with a record of the old value and the reason.
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
--   1. `public.paper_correction_audit`: one row per operator correction
--      (`act`, the paper, the key before and after, the title and journal
--      before and after for a metadata correction, the reason, the session
--      principal when one is stamped, `session_user` as `actor`, and `at`).
--      Definer-only, as 272's marker table: no privilege for PUBLIC or the
--      application role, SELECT and INSERT for `epigraph_maintenance`. No
--      foreign key: an audit row outlives the paper.
--   2. `public.paper_key_unresolved`: the flag, one row per paper whose key
--      an operator marked unresolved, naming its audit row. Definer-only too;
--      a paper deleted takes its flag with it (ON DELETE CASCADE: a public
--      row's id can be derived from its document key, so a re-ingested paper
--      must not inherit a stale flag). `papers.doi` is NOT NULL (001), so
--      marking a key unresolved leaves the key as it is. The flag is a table,
--      not a `papers` column: the application role may INSERT every `papers`
--      column but `licence` (255, 355), and a maintenance-only column would
--      be a second exception to that rule.
--   3. `public.epigraph_correct_paper_doi(paper uuid, new_doi text, reason
--      text) RETURNS uuid` (the audit row): refuses, changing nothing,
--        PKC01 no paper id;
--        PKC02 a NULL reason, or one of white space only;
--        PKC03 a NULL, blank or padded key, one spelled with a DOI
--              resolver prefix (`https://doi.org/`, `doi:`, ...): the
--              application stores the canonical key, which has none; or a
--              placeholder (`unknown`, `n/a`, ... with any trailing `/`),
--              which both transports' writers refuse as no identity
--              (`is_placeholder_document_key`, backlog cc71759f);
--        PKC04 an unknown paper;
--        PKC05 the key the paper already has (a no-op);
--        PKC06 a paper with a licence: 255's rule is that a licensed row is
--              never moved onto another key. Clear the licence with
--              `epigraph_set_paper_licence(paper, NULL, reason)` first, and
--              set it again for the corrected key after;
--        PKC07 a key another row of the SAME SCOPE holds. Since 246 a key is
--              unique per scope (`papers_document_key_scope_key`: a public
--              row, or one group's row), not globally: a group's copy may
--              carry the key of a public row. A holder is matched ignoring
--              case (`epigraph_document_key_fold`) and with its stored
--              resolver prefix removed, because the ingest lookup finds a
--              row by either (`document_key_rows_in_sql`);
--        PKC08 an UPDATE that did not change exactly one row.
--      Otherwise it locks the row, sets the key, clears the paper's
--      unresolved flag (the key is now known) and writes one `doi.correct`
--      audit row.
--   4. `public.epigraph_mark_paper_key_unresolved(paper uuid, reason text)
--      RETURNS uuid` (the audit row): PKC01, PKC02 and PKC04 as above, and
--        PKC09 a paper already marked;
--      otherwise one `key.mark_unresolved` audit row (the key it had) and the
--      flag.
--   5. `public.epigraph_correct_paper_metadata(paper uuid, title text,
--      journal text, reason text) RETURNS uuid` (the audit row). A NULL
--      title or journal leaves that field as it is (neither can be cleared
--      here). It refuses, changing nothing,
--        PMC01 no paper id;
--        PMC02 a NULL reason, or one of white space only;
--        PMC03 a given title or journal that is blank or padded;
--        PMC04 an unknown paper;
--        PMC05 a call that changes nothing (both NULL, or each given value
--              the one the paper already has);
--        PMC06 an UPDATE that did not change exactly one row.
--      Otherwise it locks the row, sets what was given and writes one
--      `metadata.correct` audit row with both fields before and after.
--   All three are SECURITY DEFINER on 172's form (`search_path = pg_catalog,
--   pg_temp`, every public object qualified), owned by
--   `epigraph_maintenance`, EXECUTE revoked from PUBLIC and from
--   `epigraph_app` and granted to `epigraph_maintenance` only (255's shape).
--
-- ===================================================================
-- 2. WHAT IT CANNOT CLOSE
-- ===================================================================
--
--   * The maintenance DSN. `epigraph_maintenance` keeps 070's table-level
--     UPDATE on `papers` and INSERT on the audit table, so a holder of that
--     DSN can still move a key, or write an audit row, by hand (255's
--     residual).
--   * The application's own title and journal writes. 255 left the
--     application role UPDATE on `title` and `journal` (the request path's
--     fill-only upsert needs it), so this definer is the AUDITED path for an
--     operator, not the only path that writes those two columns.
--   * `epigraph_record_custodial_act` (123/130) is not the audit sink: it
--     records only a live `role:platform-custodian` assignment's acts, from
--     an allowlist of three claim and privatization acts, and needs the
--     assignment and actor, which a maintenance correction does not carry.
--   * A public row's id. A public row's id is derived from its key
--     (`public_paper_id`, UUIDv5); a correction keeps the id, so the id of a
--     corrected public row derives from its OLD key. A later public ingest
--     under the old key finds no row and creates a new one, and a detached
--     (`wait: false`) public ingest under the old key plans the corrected
--     row's id (`PaperRepository::planned`) while its walk inserts under a
--     random id. Re-keying the row would orphan every foreign key onto it.
--   * Other copies of the key. A correction rewrites `papers.doi` only: the
--     `doi:` labels a document ingest put on its claims, and evidence rows
--     that name the old DOI, keep it. Evidence for the old key now finds no
--     paper, so 349 reads it as unlicensed (nothing more is retained).
--
-- ===================================================================
-- 3. THE OPERATOR PATH
-- ===================================================================
--
-- On the maintenance DSN, by paper id:
--
--   SELECT id, doi, visibility, licence FROM papers WHERE doi = '10.1234/wrong';
--   SELECT epigraph_correct_paper_doi('<paper id>', '10.1234/right',
--                                     'publisher page lists 10.1234/right');
--   SELECT epigraph_mark_paper_key_unresolved('<paper id>',
--                                             'no resolver answers this key');
--   SELECT epigraph_correct_paper_metadata('<paper id>', 'The right title', NULL,
--                                          'title as printed on the article');
--   SELECT * FROM paper_correction_audit WHERE paper_id = '<paper id>' ORDER BY at;
--
-- No binary depends on this migration. Undo: docs/runbooks/376-undo.sql.

SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- 4. THE AUDIT TABLE AND THE FLAG
-- ===================================================================
CREATE TABLE public.paper_correction_audit (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    paper_id     uuid NOT NULL,
    act          text NOT NULL
        CONSTRAINT paper_correction_audit_act_check
        CHECK (act IN ('doi.correct', 'key.mark_unresolved', 'metadata.correct')),
    old_doi      text,
    new_doi      text,
    old_title    text,
    new_title    text,
    old_journal  text,
    new_journal  text,
    reason       text NOT NULL
        CONSTRAINT paper_correction_audit_reason_check CHECK (reason !~ '^[[:space:]]*$'),
    principal_id uuid,
    actor        text NOT NULL,
    at           timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE public.paper_correction_audit IS
    'Migration 376: one row per operator correction of a papers row, written by the '
    'maintenance definers epigraph_correct_paper_doi (act doi.correct), '
    'epigraph_mark_paper_key_unresolved (act key.mark_unresolved) and '
    'epigraph_correct_paper_metadata (act metadata.correct): the key, or the title and '
    'journal, before and after, the reason, the stamped principal if any and the session '
    'user (actor). No foreign key: an audit row outlives its paper.';
CREATE INDEX paper_correction_audit_paper ON public.paper_correction_audit (paper_id, at);

CREATE TABLE public.paper_key_unresolved (
    paper_id  uuid PRIMARY KEY REFERENCES public.papers (id) ON DELETE CASCADE,
    marked_at timestamptz NOT NULL DEFAULT now(),
    audit_id  uuid NOT NULL REFERENCES public.paper_correction_audit (id)
);
COMMENT ON TABLE public.paper_key_unresolved IS
    'Migration 376: the papers rows whose document key an operator marked unresolved '
    '(epigraph_mark_paper_key_unresolved), each naming its audit row; '
    'epigraph_correct_paper_doi removes the mark. The key itself is unchanged.';

REVOKE ALL ON public.paper_correction_audit FROM PUBLIC;
REVOKE ALL ON public.paper_key_unresolved FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE ALL ON public.paper_correction_audit FROM epigraph_app';
        EXECUTE 'REVOKE ALL ON public.paper_key_unresolved FROM epigraph_app';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'GRANT SELECT, INSERT ON public.paper_correction_audit TO epigraph_maintenance';
        EXECUTE 'GRANT SELECT, INSERT, DELETE ON public.paper_key_unresolved '
                'TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 376 tables '
                     'are readable by their owner only.';
    END IF;
END $$;

-- TENANCY: neither table has a `claim_id` column or a foreign key to
-- `claims`, so neither is in the generated protected set
-- (`tenancy_coverage.rs`), and neither is a tier-A entity: both are operator
-- governance state, read and written by the maintenance role and its
-- definers only, like 356's `agent_scopes`. No row security and no tenancy
-- columns; the application role holds no privilege on either
-- (`rls_enforcement.rs::NO_APP_SELECT`). A maintenance login reads every
-- corrected key and reason, a group-private paper's included; it already
-- reads every `papers` row.

-- ===================================================================
-- 5. THE KEY CORRECTION
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_correct_paper_doi(
    p_paper uuid, p_new_doi text, p_reason text)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    -- `DOI_KEY_PREFIXES` (epigraph-db repos/paper.rs), matched ignoring case.
    c_prefix constant text := '^((https?://)?((dx|www)\.)?doi\.org/|doi:)';
    -- `DOI_PLACEHOLDERS` (epigraph-core domain/evidence.rs), plus the empty
    -- key a run of `/` leaves; compared lower-cased with trailing white
    -- space and `/` removed (`is_placeholder_document_key`).
    c_placeholders constant text[] :=
        ARRAY['', 'unknown', 'n/a', 'na', 'none', 'null', 'nil', '-', 'tbd'];
    v_doi     text;
    v_licence text;
    v_scope   uuid;
    v_holder  uuid;
    v_n       bigint;
    v_audit   uuid;
BEGIN
    IF p_paper IS NULL THEN
        RAISE EXCEPTION 'PKC01: correcting a paper''s key needs the paper id; nothing was '
                        'changed' USING ERRCODE = '22023';
    END IF;
    IF p_reason IS NULL OR p_reason ~ '^[[:space:]]*$' THEN
        RAISE EXCEPTION 'PKC02: correcting a paper''s key needs a reason (where the right '
                        'key was read); nothing was changed' USING ERRCODE = '22023';
    END IF;
    IF p_new_doi IS NULL OR p_new_doi = '' OR p_new_doi ~ '^[[:space:]]|[[:space:]]$'
       OR p_new_doi ~* c_prefix
       OR pg_catalog.lower(pg_catalog.regexp_replace(p_new_doi, '[[:space:]/]+$', ''))
          = ANY (c_placeholders) THEN
        RAISE EXCEPTION 'PKC03: % is not a canonical document key (blank, padded, a '
                        'placeholder, or spelled with a DOI resolver prefix); nothing was '
                        'changed',
                        pg_catalog.quote_nullable(p_new_doi)
            USING ERRCODE = '22023',
                  HINT = 'Pass the bare DOI (10.xxxx/...), as ingest stores it.';
    END IF;

    SELECT p.doi, p.licence,
           CASE WHEN p.visibility = 'public'
                THEN '00000000-0000-0000-0000-000000000000'::uuid
                ELSE p.owner_group_id END
      INTO v_doi, v_licence, v_scope
      FROM public.papers p WHERE p.id = p_paper FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'PKC04: no paper %; nothing was changed', p_paper
            USING ERRCODE = '22023';
    END IF;
    IF v_doi = p_new_doi THEN
        RAISE EXCEPTION 'PKC05: paper % already has the key %; nothing was changed',
                        p_paper, p_new_doi USING ERRCODE = '22023';
    END IF;
    IF v_licence IS NOT NULL THEN
        RAISE EXCEPTION 'PKC06: paper % carries the licence %, which was set for its '
                        'current key; nothing was changed', p_paper, v_licence
            USING ERRCODE = '55000',
                  HINT = 'Clear it with epigraph_set_paper_licence(paper, NULL, reason), '
                         'correct the key, then set the licence the corrected key carries.';
    END IF;

    SELECT k.id INTO v_holder
      FROM public.papers k
     WHERE k.id <> p_paper
       AND CASE WHEN k.visibility = 'public'
                THEN '00000000-0000-0000-0000-000000000000'::uuid
                ELSE k.owner_group_id END = v_scope
       -- The holder's key with any resolver prefix removed, folded: an exact
       -- holder, a case variant and a legacy prefixed spelling all match.
       AND public.epigraph_document_key_fold(pg_catalog.btrim(pg_catalog.regexp_replace(
               pg_catalog.btrim(k.doi), c_prefix, '', 'i')))
           = public.epigraph_document_key_fold(p_new_doi)
     ORDER BY k.id
     LIMIT 1;
    IF FOUND THEN
        RAISE EXCEPTION 'PKC07: paper % of the same scope already holds the key % (or a '
                        'spelling of it); nothing was changed', v_holder, p_new_doi
            USING ERRCODE = '23505';
    END IF;

    UPDATE public.papers SET doi = p_new_doi WHERE id = p_paper;
    GET DIAGNOSTICS v_n = ROW_COUNT;
    IF v_n <> 1 THEN
        RAISE EXCEPTION 'PKC08: the key of paper % was not changed (% rows); nothing was '
                        'changed', p_paper, v_n USING ERRCODE = '55000';
    END IF;

    DELETE FROM public.paper_key_unresolved WHERE paper_id = p_paper;

    INSERT INTO public.paper_correction_audit
        (paper_id, act, old_doi, new_doi, reason, principal_id, actor)
    VALUES (p_paper, 'doi.correct', v_doi, p_new_doi, p_reason,
            public.epigraph_principal_id(), session_user::text)
    RETURNING id INTO v_audit;
    RETURN v_audit;
END $$;

-- ===================================================================
-- 6. THE UNRESOLVED MARK
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_mark_paper_key_unresolved(
    p_paper uuid, p_reason text)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_doi   text;
    v_audit uuid;
BEGIN
    IF p_paper IS NULL THEN
        RAISE EXCEPTION 'PKC01: marking a paper''s key unresolved needs the paper id; '
                        'nothing was changed' USING ERRCODE = '22023';
    END IF;
    IF p_reason IS NULL OR p_reason ~ '^[[:space:]]*$' THEN
        RAISE EXCEPTION 'PKC02: marking a paper''s key unresolved needs a reason; nothing '
                        'was changed' USING ERRCODE = '22023';
    END IF;

    SELECT p.doi INTO v_doi FROM public.papers p WHERE p.id = p_paper FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'PKC04: no paper %; nothing was changed', p_paper
            USING ERRCODE = '22023';
    END IF;
    IF EXISTS (SELECT 1 FROM public.paper_key_unresolved u WHERE u.paper_id = p_paper) THEN
        RAISE EXCEPTION 'PKC09: the key of paper % is already marked unresolved; nothing '
                        'was changed', p_paper USING ERRCODE = '22023';
    END IF;

    INSERT INTO public.paper_correction_audit
        (paper_id, act, old_doi, new_doi, reason, principal_id, actor)
    VALUES (p_paper, 'key.mark_unresolved', v_doi, NULL, p_reason,
            public.epigraph_principal_id(), session_user::text)
    RETURNING id INTO v_audit;
    INSERT INTO public.paper_key_unresolved (paper_id, audit_id) VALUES (p_paper, v_audit);
    RETURN v_audit;
END $$;

-- ===================================================================
-- 7. THE TITLE AND JOURNAL CORRECTION
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_correct_paper_metadata(
    p_paper uuid, p_title text, p_journal text, p_reason text)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_doi         text;
    v_old_title   text;
    v_old_journal text;
    v_new_title   text;
    v_new_journal text;
    v_n           bigint;
    v_audit       uuid;
BEGIN
    IF p_paper IS NULL THEN
        RAISE EXCEPTION 'PMC01: correcting a paper''s title or journal needs the paper id; '
                        'nothing was changed' USING ERRCODE = '22023';
    END IF;
    IF p_reason IS NULL OR p_reason ~ '^[[:space:]]*$' THEN
        RAISE EXCEPTION 'PMC02: correcting a paper''s title or journal needs a reason (where '
                        'the right value was read); nothing was changed'
            USING ERRCODE = '22023';
    END IF;
    IF p_title ~ '^[[:space:]]*$' OR p_title ~ '^[[:space:]]|[[:space:]]$'
       OR p_journal ~ '^[[:space:]]*$' OR p_journal ~ '^[[:space:]]|[[:space:]]$' THEN
        RAISE EXCEPTION 'PMC03: a corrected title or journal may be neither blank nor padded '
                        '(pass NULL to leave a field as it is); nothing was changed'
            USING ERRCODE = '22023';
    END IF;

    SELECT p.doi, p.title, p.journal INTO v_doi, v_old_title, v_old_journal
      FROM public.papers p WHERE p.id = p_paper FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'PMC04: no paper %; nothing was changed', p_paper
            USING ERRCODE = '22023';
    END IF;
    v_new_title := COALESCE(p_title, v_old_title);
    v_new_journal := COALESCE(p_journal, v_old_journal);
    IF v_new_title IS NOT DISTINCT FROM v_old_title
       AND v_new_journal IS NOT DISTINCT FROM v_old_journal THEN
        RAISE EXCEPTION 'PMC05: the call changes neither the title nor the journal of paper '
                        '%; nothing was changed', p_paper USING ERRCODE = '22023';
    END IF;

    UPDATE public.papers SET title = v_new_title, journal = v_new_journal
     WHERE id = p_paper;
    GET DIAGNOSTICS v_n = ROW_COUNT;
    IF v_n <> 1 THEN
        RAISE EXCEPTION 'PMC06: the title and journal of paper % were not changed (% rows); '
                        'nothing was changed', p_paper, v_n USING ERRCODE = '55000';
    END IF;

    INSERT INTO public.paper_correction_audit
        (paper_id, act, old_doi, new_doi, old_title, new_title, old_journal, new_journal,
         reason, principal_id, actor)
    VALUES (p_paper, 'metadata.correct', v_doi, NULL, v_old_title, v_new_title,
            v_old_journal, v_new_journal, p_reason, public.epigraph_principal_id(),
            session_user::text)
    RETURNING id INTO v_audit;
    RETURN v_audit;
END $$;

-- ===================================================================
-- 8. OWNER AND EXECUTE: the maintenance role only
-- ===================================================================
REVOKE EXECUTE ON FUNCTION public.epigraph_correct_paper_doi(uuid, text, text) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.epigraph_mark_paper_key_unresolved(uuid, text) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.epigraph_correct_paper_metadata(uuid, text, text, text)
    FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.epigraph_correct_paper_doi(uuid, text, '
                'text) FROM epigraph_app';
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.epigraph_mark_paper_key_unresolved(uuid, '
                'text) FROM epigraph_app';
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.epigraph_correct_paper_metadata(uuid, text, '
                'text, text) FROM epigraph_app';
    END IF;
    -- Under a non-member owner each definer fails CLOSED: the owner holds no
    -- INSERT on the audit table, so every call errors 42501 and its UPDATE
    -- rolls back (`epigraph-tenancy-backfill verify` checks the owner,
    -- DEFERRED_DEFINER_FUNCTIONS).
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        ALTER FUNCTION public.epigraph_correct_paper_doi(uuid, text, text)
            OWNER TO epigraph_maintenance;
        ALTER FUNCTION public.epigraph_mark_paper_key_unresolved(uuid, text)
            OWNER TO epigraph_maintenance;
        ALTER FUNCTION public.epigraph_correct_paper_metadata(uuid, text, text, text)
            OWNER TO epigraph_maintenance;
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_correct_paper_doi(uuid, text, '
                'text) TO epigraph_maintenance';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_mark_paper_key_unresolved(uuid, '
                'text) TO epigraph_maintenance';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_correct_paper_metadata(uuid, text, '
                'text, text) TO epigraph_maintenance';
    END IF;
END $$;

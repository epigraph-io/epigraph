-- 478_objects_an_older_table_can_lack.sql
-- What current code reads must exist on every database, also on one whose
-- tables were created before migration 001 was written.
--
-- WHY
-- The ledger says that a version was recorded, not that every object of it
-- exists: such a database records 001 as applied and keeps its own older
-- tables. No later migration states these objects again. 496 does the same for
-- two CHECKs of `edges`.
--
-- WHAT IT GUARANTEES
-- 1. `edges.prov_type` exists: varchar(100), nullable, no default, as in 001.
--    A supersession and `epigraph-operator retire-repeated-edges` compare it,
--    and fail with 42703 without it. Where the column stands nothing is done.
-- 2. `epigraph_agent_principal_reason` (475) answers whatever columns
--    `source_artifacts` has. Its arm on that table names `agent_id`; a table
--    without that column now counts as naming no agent. Only that arm changes:
--    the function's own definition is read, the arm is replaced, and the rest,
--    the owner, the ACL and the comment stay. So this file also applies over a
--    later body that kept the arm, and does nothing where the new arm stands.
--    A definition without exactly one such arm is refused (55000).
--    Every other error is still raised: a missing table (42P01), an `agent_id`
--    that is no uuid (42883), and any other column the rule reads (42703).
-- 3. `evidence_signature_requires_signer` stands: a signature and its signer
--    are both there or both absent. Added only where it is missing, NOT VALID:
--    every later INSERT and UPDATE is checked, old rows are neither read nor
--    changed. An old row that breaks the rule can be deleted but not updated
--    (23514), so count them first (docs/deploy.md, row 478).
--    A CHECK of that name with another rule is refused (55000): the guarantee
--    would be false, and the migrator's default log hides a WARNING.
--    `evidence.signer_id` is ON DELETE SET NULL, so an agent that signed
--    evidence cannot be deleted while the rule stands. No route, tool or
--    operator verb deletes an agent, and a database built from 001 has always
--    refused it, as `claims` and `edges` do for their own signers.
--
-- HOW THE NEW ARM WORKS. `agent_id` is written without a table name inside a
-- subquery on `source_artifacts`. SQL looks for it in that table first and then
-- in the enclosing row `absent`, whose `agent_id` is NULL and equals nothing.
-- With the column the arm asks what 475 asked, through the same index.
--
-- LOCKS. None on a table on a database built from 001. Otherwise ACCESS
-- EXCLUSIVE on `evidence` and `edges`, each only if it changes, until this file
-- commits. Both are catalog changes (no scan, no rewrite), so the time does not
-- grow with the tables. Reads and writes queue behind the wait for a lock, at
-- most the 3 s `lock_timeout` for each; then the file fails and changes nothing.
-- To retry, start the migrator again at a quiet moment.
--
-- DEPLOY: BEFORE a binary that compares `edges.prov_type`; an older binary does
-- not read the column. UNDO: `docs/runbooks/478-undo.sql`.

SET LOCAL lock_timeout = '3s';

-- 3. The evidence rule. First, so that the two locks are taken in the order in
--    which a writer of both tables takes them.
DO $$
DECLARE
    -- 001's rule as PostgreSQL prints it.
    c_rule CONSTANT text := '(((signature IS NULL) AND (signer_id IS NULL)) OR '
                            '((signature IS NOT NULL) AND (signer_id IS NOT NULL)))';
    v_rule text;
BEGIN
    SELECT pg_catalog.pg_get_expr(c.conbin, c.conrelid) INTO v_rule
      FROM pg_catalog.pg_constraint c
     WHERE c.conrelid = 'public.evidence'::regclass
       AND c.contype = 'c'
       AND c.conname = 'evidence_signature_requires_signer';
    IF v_rule <> c_rule THEN
        RAISE EXCEPTION '478: the CHECK evidence_signature_requires_signer on evidence states '
                        'another rule: %; nothing was changed', v_rule
            USING ERRCODE = '55000',
                  HINT = 'Rename or drop that constraint, then start the migrator again.';
    END IF;
    IF v_rule IS NULL THEN
        ALTER TABLE public.evidence
            ADD CONSTRAINT evidence_signature_requires_signer
            CHECK (((signature IS NULL) AND (signer_id IS NULL))
                OR ((signature IS NOT NULL) AND (signer_id IS NOT NULL))) NOT VALID;
        COMMENT ON CONSTRAINT evidence_signature_requires_signer ON public.evidence IS
            'Restored by migration 478';
        RAISE NOTICE '478: evidence_signature_requires_signer added, NOT VALID';
    END IF;
END $$;

-- 1. The column.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a
                    WHERE a.attrelid = 'public.edges'::regclass
                      AND a.attname = 'prov_type'
                      AND NOT a.attisdropped) THEN
        ALTER TABLE public.edges ADD COLUMN prov_type character varying(100);
        RAISE NOTICE '478: edges.prov_type added';
    END IF;
END $$;

-- 2. The rule's arm on `source_artifacts`.
DO $$
DECLARE
    c_old CONSTANT text :=
        'WHEN EXISTS (SELECT 1 FROM public.source_artifacts x WHERE x.agent_id = p_agent)';
    c_new CONSTANT text :=
        'WHEN EXISTS (SELECT 1 FROM (SELECT NULL::uuid AS agent_id) absent
                      WHERE EXISTS (SELECT 1 FROM public.source_artifacts WHERE agent_id = p_agent))';
    v_oid oid := pg_catalog.to_regprocedure('public.epigraph_agent_principal_reason(uuid)');
    v_def text;
    v_old integer;
    v_new integer;
BEGIN
    IF v_oid IS NOT NULL THEN
        v_def := pg_catalog.pg_get_functiondef(v_oid);
        v_old := (length(v_def) - length(replace(v_def, c_old, ''))) / length(c_old);
        v_new := (length(v_def) - length(replace(v_def, c_new, ''))) / length(c_new);
    END IF;
    IF v_old = 0 AND v_new = 1 THEN
        RETURN;
    END IF;
    IF v_old IS DISTINCT FROM 1 OR v_new IS DISTINCT FROM 0 THEN
        RAISE EXCEPTION '478: epigraph_agent_principal_reason(uuid) is absent or does not hold '
                        'its source_artifacts arm once, as 475 wrote it; nothing was changed'
            USING ERRCODE = '55000',
                  HINT = 'Re-state the arm for the present body in a later migration.';
    END IF;
    EXECUTE replace(v_def, c_old, c_new);
END $$;

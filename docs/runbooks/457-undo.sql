-- Undo migration 457 (provenance_patch_rows_keep_tenancy, backlog 4e88eb1c):
-- restore 421's `epigraph_provenance_log_follow()` body, under which a record's
-- patch rows follow it to public.
--
-- WHAT IT LEAVES, on purpose:
--   * every ledger row as it is. A payload row 457 left behind stays with its
--     group: the undo publishes nothing. BUT under 421's body the next tenancy
--     change of its record re-stamps it to the record's pair. List those rows
--     first:
--       SELECT p.id, p.record_type, p.record_id, p.owner_group_id
--         FROM provenance_log p
--         LEFT JOIN claims c ON p.record_type = 'claim' AND c.id = p.record_id
--         LEFT JOIN edges  e ON p.record_type = 'edge'  AND e.id = p.record_id
--        WHERE p.visibility = 'group' AND p.patch_payload IS NOT NULL
--          AND p.tenancy_basis = 'record'
--          AND (p.owner_group_id, p.visibility, p.co_owner_group_id)
--              IS DISTINCT FROM (COALESCE(c.owner_group_id, e.owner_group_id),
--                                COALESCE(c.visibility, e.visibility),
--                                e.co_owner_group_id);
--   * 457's `_sqlx_migrations` row; re-introducing the rule is a NEW migration,
--     never a re-run of 457.
--
-- No binary has to be rolled back first: the operator CLI built with 457
-- accepts both behaviours. An OLDER CLI refuses a batch that touches a
-- record with a kept row.
--
-- Run on the migration (superuser) DSN. One transaction, idempotent. CREATE OR
-- REPLACE keeps the function's owner and ACL. To take 421 out as well, run
-- docs/runbooks/421-undo.sql after this.
--
-- PRECONDITION: the live body is 457's (or already 421's), else this refuses
-- 55000 and changes nothing: a later migration re-stated the function, and it
-- is undone first.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_provenance_log_follow()');
    IF v_got IS DISTINCT FROM 'b897bf6f924cf356696f8a322974e7d0'
       AND v_got IS DISTINCT FROM '3c5dd9c7235bb6cfc14e20adacf6d961' THEN
        RAISE EXCEPTION '457-undo: epigraph_provenance_log_follow (prosrc md5 %) is neither '
                        '457''s body nor 421''s: a later migration re-stated it. Undo that '
                        'migration first; nothing was changed', v_got
              USING ERRCODE = '55000';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_provenance_log_follow() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE g uuid; v character varying(16); co uuid;
BEGIN
    IF TG_TABLE_NAME = 'agents' THEN
        g  := COALESCE(NEW.scope_group_id, '00000000-0000-0000-0000-000000000000'::uuid);
        v  := CASE WHEN NEW.scope_group_id IS NULL THEN 'public' ELSE 'group' END;
        co := NULL;
    ELSIF TG_TABLE_NAME = 'edges' THEN
        g := NEW.owner_group_id; v := NEW.visibility; co := NEW.co_owner_group_id;
    ELSE
        g := NEW.owner_group_id; v := NEW.visibility; co := NULL;
    END IF;
    UPDATE public.provenance_log p
       SET owner_group_id = g, visibility = v, co_owner_group_id = co
     WHERE p.record_type = TG_ARGV[0]
       AND p.record_id = NEW.id
       AND p.tenancy_basis = 'record'
       AND (p.owner_group_id, p.visibility, p.co_owner_group_id) IS DISTINCT FROM (g, v, co);
    RETURN NULL;
END $$;

COMMENT ON FUNCTION public.epigraph_provenance_log_follow() IS NULL;
COMMENT ON COLUMN public.provenance_log.visibility IS
    'The visibility of the row''s record; see owner_group_id (migration 421).';

COMMIT;

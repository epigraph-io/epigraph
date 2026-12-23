-- 462: ignore another group's decomposition when deciding whether a claim is
-- a compound.
--
-- CONTRACT. This re-states migration 193's SECURITY DEFINER
-- `public.epigraph_claim_is_compound(uuid)` so its body stays the one SQL copy
-- of `claim_role::IS_COMPOUND_SQL` (the Rust template, schema-qualified;
-- `crates/epigraph-db/tests/claim_is_compound_definer.rs` compares the two).
-- The only change from 193 is in the `has_decomposition` clause: an in-force
-- `decomposes_to` out-edge counts toward compound-ness only when the EDGE is
-- owned or co-owned by the claim's own group, is owned or co-owned by a group
-- the claim's AUTHOR is a writer or admin of, is a public (world-group)
-- decomposition, or the claim has no owner group.
--
-- WHY. The role was decided on the whole graph regardless of who added the
-- decomposition, so any writer could attach a PRIVATE `decomposes_to` child to
-- another group's claim, flip it to compound, and freeze its cached belief: a
-- compound derives its belief from its atoms, so the claim's own evidence
-- stopped moving its score. Counting only the claim's own side's decomposition
-- makes an outsider's private decomposition inert for the role, which restores
-- the claim owner's control over its belief while still letting outsiders add
-- dispute edges.
--
-- THE AUTHOR-MEMBERSHIP ARM is what lets a group member's own private
-- decomposition of their PUBLIC claim count. A public claim is world- or
-- seed-owned, but a member's edge is owned by their group, so the owner-group
-- match alone would wrongly drop it (an own decomposition, not an outsider's).
-- The arm reads `public.group_memberships`, which is FORCE ROW LEVEL SECURITY;
-- its policy admits the definer frame (`epigraph_definer_bypass()`, migration
-- 077), so inside this definer the membership is decided on the whole graph.
-- Spliced onto an application session the same clause is row-security filtered,
-- exactly as the `edges` and `claims` reads are; the freeze decisions all call
-- this definer, so they see the whole graph. The clause contributes only to
-- the compound boolean, never a membership row, so it is no disclosure path.
--
-- The world-group (public) exception keeps every PUBLIC compound a compound: an
-- edge's owner is the MEET of its endpoints, so a world-owned edge has a public
-- target and reaches no hidden child — it cannot freeze a belief. Without it a
-- public claim's own PUBLIC decomposition would be dropped, because a public
-- claim's owner is the seed group while its public edge is stamped to the world
-- group (the meet of two public endpoints).
--
-- Everything else -- SECURITY DEFINER, STABLE, path `pg_catalog, pg_temp`,
-- owner `epigraph_maintenance`, the PUBLIC revoke and the role grants -- is
-- unchanged. CREATE OR REPLACE keeps the existing owner and ACL; the block
-- below re-states them to match 193 and the authority snapshot.

CREATE OR REPLACE FUNCTION public.epigraph_claim_is_compound(p_claim_id uuid)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.claims c
         WHERE c.id = p_claim_id
           AND (EXISTS (SELECT 1 FROM public.edges role_out
                          JOIN public.claims role_child ON role_child.id = role_out.target_id
                         WHERE role_out.source_id = c.id
                           AND role_out.source_type = 'claim'
                           AND role_out.target_type = 'claim'
                           AND role_out.relationship = 'decomposes_to'
                           AND (role_out.valid_to IS NULL OR role_out.valid_to > pg_catalog.now())
                           AND COALESCE(role_child.is_current, true)
                           AND (c.owner_group_id IS NULL
                                OR role_out.owner_group_id = c.owner_group_id
                                OR role_out.co_owner_group_id = c.owner_group_id
                                OR role_out.owner_group_id = '00000000-0000-0000-0000-000000000000'
                                OR EXISTS (SELECT 1 FROM public.group_memberships role_gm
                                            WHERE role_gm.agent_id = c.agent_id
                                              AND role_gm.revoked_at IS NULL
                                              AND role_gm.role IN ('writer', 'admin')
                                              AND role_gm.group_id IN (role_out.owner_group_id, role_out.co_owner_group_id))))
                AND NOT EXISTS (WITH RECURSIVE role_up(id, depth) AS (
                                    SELECT c.id, 0
                                    UNION
                                    SELECT role_ue.source_id, role_up.depth + 1
                                      FROM role_up
                                      JOIN public.edges role_ue ON role_ue.target_id = role_up.id
                                      JOIN public.claims role_upc ON role_upc.id = role_ue.source_id
                                     WHERE role_ue.relationship = 'decomposes_to'
                                       AND role_ue.source_type = 'claim'
                                       AND role_ue.target_type = 'claim'
                                       AND (role_ue.valid_to IS NULL OR role_ue.valid_to > pg_catalog.now())
                                       AND COALESCE(role_upc.is_current, true)
                                       AND role_up.depth < 6)
                                SELECT 1 FROM role_up
                                  JOIN public.claims role_root ON role_root.id = role_up.id
                                 WHERE COALESCE(role_root.properties->>'source_type' = 'workflow'
                                                AND role_root.agent_id IN (
                                                    SELECT role_sa.agent_id FROM public.system_agents role_sa
                                                     WHERE role_sa.role = 'workflow-ingest'), false)
                                   AND NOT EXISTS (SELECT 1 FROM public.edges role_in
                                                     JOIN public.claims role_parent ON role_parent.id = role_in.source_id
                                                    WHERE role_in.target_id = role_up.id
                                                      AND role_in.source_type = 'claim'
                                                      AND role_in.target_type = 'claim'
                                                      AND role_in.relationship = 'decomposes_to'
                                                      AND (role_in.valid_to IS NULL OR role_in.valid_to > pg_catalog.now())
                                                      AND COALESCE(role_parent.is_current, true))
                                   AND NOT EXISTS (SELECT 1 FROM role_up role_uo
                                                     JOIN public.claims role_oroot ON role_oroot.id = role_uo.id
                                                    WHERE NOT COALESCE(role_oroot.properties->>'source_type' = 'workflow'
                                                                       AND role_oroot.agent_id IN (
                                                                           SELECT role_sa.agent_id FROM public.system_agents role_sa
                                                                            WHERE role_sa.role = 'workflow-ingest'), false)
                                                      AND NOT EXISTS (SELECT 1 FROM public.edges role_in
                                                                        JOIN public.claims role_parent ON role_parent.id = role_in.source_id
                                                                       WHERE role_in.target_id = role_uo.id
                                                                         AND role_in.source_type = 'claim'
                                                                         AND role_in.target_type = 'claim'
                                                                         AND role_in.relationship = 'decomposes_to'
                                                                         AND (role_in.valid_to IS NULL OR role_in.valid_to > pg_catalog.now())
                                                                         AND COALESCE(role_parent.is_current, true))))
                AND NOT (c.labels @> ARRAY['rule']::text[]
                         AND EXISTS (SELECT 1 FROM public.edges role_rc
                                       JOIN public.claims role_concl ON role_concl.id = role_rc.target_id
                                      WHERE role_rc.source_id = c.id
                                        AND role_rc.source_type = 'claim'
                                        AND role_rc.target_type = 'claim'
                                        AND role_rc.relationship = 'rule_conclusion'
                                        AND (role_rc.valid_to IS NULL OR role_rc.valid_to > pg_catalog.now())
                                        AND COALESCE(role_concl.is_current, true)))))
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_claim_is_compound(uuid) FROM PUBLIC;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_claim_is_compound(uuid) OWNER TO epigraph_maintenance';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_claim_is_compound(uuid) TO epigraph_maintenance';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_claim_is_compound(uuid) TO epigraph_app';
    END IF;
END $$;

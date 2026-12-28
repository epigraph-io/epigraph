-- ===================================================================
-- authored-edge-repair-2c06774e.sql: put agent AUTHORED edges that a
-- pre-K1 supersede, dedup or consolidate cascade MOVED onto a newer claim
-- back on the claim the agent wrote. Backlog 2c06774e (phase-0 P0-10a).
-- Undo: authored-edge-repair-2c06774e-undo.sql (same directory).
--
-- WHY. Before the supersede architecture's K1 (ruling R-133), the supersede,
-- dedup and consolidate edge migrations re-pointed every edge of a retired
-- claim onto its replacement, agents' AUTHORED edges included. Each such edge
-- now credits its agent with a claim it never wrote (a successor, a dedup
-- canonical or a merged claim) and strips the retired claim of the record of
-- who wrote it. K1 stops new moves; this runbook repairs the history.
--
-- READ FIRST
--   * ORDER. Run it only AFTER the CORROBORATED verb (dedup hits, novelty
--     attaches and REST re-submits write CORROBORATED, not AUTHORED) is
--     deployed, and BEFORE the pre-391 AUTHORED cleanup (backlog 5fb527c4).
--     That cleanup selects AUTHORED edges whose source is not the claim's
--     author, which is exactly what a moved edge looks like; repairing first
--     puts each moved edge back where its source IS the author.
--   * Run on the migration (superuser) DSN: `edges` and `claims` are FORCE
--     RLS, so on any other role the census would silently cover only the rows
--     that role can read. The file refuses such a role (42501) and a session
--     that is not the maintenance bypass (migration 391's guard admits an
--     AUTHORED INSERT from any source only there).
--   * Take a fresh full backup first. Quiet window: each apply run is one
--     transaction holding row locks on its batch, `lock_timeout` 3s.
--
-- HOW TO RUN. The file is a DRY RUN unless the session sets the apply flag.
-- Never chain the two: read the dry run, then apply what it reported.
--   1. Dry run (writes nothing; no table, no schema):
--        psql "$DSN" -v ON_ERROR_STOP=1 -f authored-edge-repair-2c06774e.sql
--      It lists every candidate edge (cause, resolution, the claim it would be
--      restored to), raises NOTICEs with the counts by cause and resolution,
--      and prints the CENSUS FINGERPRINT (an md5 over every listed row's edge
--      id, planned target, planned action, author match and reported
--      candidates; the report-only rows, `own_claim` and `author_mismatch`
--      included, are in it). On an `author_mismatch` or `ambiguous` row it
--      also lists `candidate_ids`, every candidate original the walk found,
--      with `candidate_authors` in the same order, so each row can be decided
--      without re-walking the graph. They are report-only: they never feed
--      `original_id` and never make a row applicable. A NOTICE
--      counts the `own_claim` and `author_mismatch` rows, which need a
--      per-row operator decision. The dry run refuses (XX000) if a row it
--      would repair does not move a credit from a claim its source did not
--      write onto one it did.
--   2. Apply, one batch per run (default 500 edges, `authored_repair.batch`):
--        PGOPTIONS='-c authored_repair.apply=on -c authored_repair.census=<fingerprint>' psql "$DSN" -v ON_ERROR_STOP=1 -f authored-edge-repair-2c06774e.sql
--      The apply refuses (55000, nothing written) unless the fingerprint it
--      is given equals the one it computes: an apply without a dry run, or
--      after the graph changed since the dry run, does nothing. Repaired rows
--      stay in the fingerprint (from the backup table), and no row's
--      resolution depends on which batch it falls in (see THE RESOLUTION), so
--      every batch takes the SAME fingerprint. Re-run until the NOTICE says 0
--      remaining.
--   3. Dry run again: every repairable row reads `done`, and the in-force
--      census of repairable moved edges is 0. The report-only rows remain,
--      documented (`own_claim`, `author_mismatch`, `ambiguous`,
--      `no_original`, `dangling`, `reserved_marker`, `declared_private`,
--      `report_only`).
--
-- THE CENSUS (one row per edge). An IN-FORCE edge with source_type 'agent',
-- target_type 'claim' and relationship exactly 'AUTHORED', EXCLUDING
--   * `properties->>'corroboration' = 'true'` and
--     `properties->>'was_created' = 'false'` (a re-assertion of an existing
--     claim, legacy AUTHORED before CORROBORATED existed: it was written to
--     the claim it names, and nothing moved it);
--   * `properties ? 'supersede_act'` (the supersession actor's act edge,
--     written to the successor by the act itself);
-- and of those:
--   * arm `target_newer`: the target claim was created at least ONE SECOND
--     after the edge. The gap is the minimum that counts as a move: a
--     claim-writing act stores the edge and the claim in one transaction, and
--     the claim's `created_at` can trail the edge's by milliseconds (an
--     application clock against the database's). Such rows, from the claim's
--     own author with no properties, are same-transaction clock noise, not
--     moves. A real move goes to a
--     claim written later by another act, hours to months later. A row past
--     the gap whose target its own source wrote is listed as `own_claim` and
--     never applied (THE RESOLUTION).
--   * arm `older_survivor`, REPORT ONLY: the target is older than the edge,
--     was not written by the edge's source, and a duplicate or merge source
--     the edge's source DID write was retired into it, with no in-force
--     AUTHORED edge of its own. A dedup into an OLDER canonical moved the
--     edge too, but leaves no timestamp evidence, and no audit table of
--     dedup or consolidate moves exists to confirm it. These rows are
--     listed and counted and never repaired here.
--
-- THE CAUSE (from the graph itself; there is no move audit to read). From
-- the moved edge's target, walk back to the claim(s) it replaced, hop by hop,
-- through any of:
--   supersede    the node's `supersedes` names an OLDER claim, and nothing
--                marks the pair as a dedup or a merge (a successor
--                supersedes its predecessor);
--   dedup        a claim whose `supersedes` names the node AND is marked as
--                its duplicate: `properties.deduped_into` = the node, an
--                in-force or retired `same_as` edge to it carrying
--                `properties.dedup`, or `retired_kind = 'identity'`;
--   consolidate  a claim whose `supersedes` names the node AND is one of the
--                node's merge sources (`properties.merge.merged_from`) or has
--                `retired_kind = 'merge'`;
-- and keep walking from a node created at or after the edge (+1 s). The
-- candidates are the nodes reached that already existed when the edge was
-- written. The original is the candidate the edge's source wrote, and the
-- repair needs EXACTLY ONE such candidate: a candidate another agent wrote is
-- never chosen, even when it is the only one. The cause is the kind of the
-- first hop on that path (the relation the moved target has to it).
--   unknown      no hop leads anywhere (the target replaced nothing this
--                walk can name: an unmarked retirement, a hand-written row,
--                an edge written with an old `created_at`). Never repaired.
--
-- THE RESOLUTION (what an apply does with the row). `restore`,
-- `retire_only` and `reserved_marker` all need `author_match`: the moved
-- target was NOT written by the edge's source and the original WAS. Every
-- resolution but `restore` and `retire_only` is listed, counted and left
-- exactly as it is.
--   own_claim    the moved target was written by the edge's own source (a
--                supersede that carried A's edge from A's X onto A's own
--                successor Y): the edge already credits its source with a
--                claim it wrote, and retiring it would strip that true
--                authorship (Y may hold no other AUTHORED edge). Decided
--                before anything else. Never applied; a per-row operator
--                decision;
--   author_mismatch  the walk found exactly one candidate original and the
--                edge's source did not write it: restoring onto it would
--                credit the source with another agent's claim. Never applied;
--                a per-row operator decision;
--   restore      retire the moved edge and insert its replacement on the
--                original claim; ONE per (source, original): when several
--                moved edges of one agent go back to the same claim, the
--                lowest edge id restores (or the one an earlier batch already
--                restored) and the others are retire_only, whatever the
--                batch size;
--   retire_only  the source already holds another in-force AUTHORED edge on
--                the original claim (not another repairable moved edge, and
--                not a replacement this repair wrote; an `own_claim` edge
--                counts), or a sibling moved edge restores it: retire the
--                moved edge, insert nothing;
--   ambiguous    two or more candidates the edge's source wrote, or no such
--                candidate and two or more another agent wrote;
--   no_original  cause `unknown`;
--   dangling     an endpoint (source, moved target or original) no longer
--                validates (`validate_edge_reference`); `edges_validate_refs`
--                may refuse its UPDATE (before 530: any) and abort the batch;
--   reserved_marker  a `restore` whose moved row carries a key or label only
--                its owning act may write (the dedup identity record, the
--                ingest record and authorship keys, the ingest-written
--                marker or an `epigraph:` label; migrations 198/208, 369,
--                399): its copy would be refused, and forging the act's
--                declaration to write it is not this runbook's to do;
--   declared_private  the moved row carries a recorded declaration, but the
--                agent or the original claim is no longer public. Since
--                migration 450 a fresh INSERT records the declaration and
--                intersects it with the endpoints' own groups, or is refused
--                (TEN07) when the edge would need a third group, which would
--                roll the whole batch back. Left for an operator;
--   report_only  arm `older_survivor`.
-- Only `restore` and `retire_only` are ever applied, and only with
-- `author_match`: the apply takes no other row, and the backup table's CHECK
-- refuses one.
--
-- WHAT AN APPLY WRITES, per row, in this order:
--   1. the backup row in `ops_backup.authored_edge_repair_2c06774e`: the
--      moved edge's full row (`to_jsonb`), cause, original, resolution, the
--      replacement's id and the repair time;
--   2. RETIRE the moved edge: `valid_to = now()` and nothing else. It is
--      never re-pointed in place: an edge's v1 attestation digest covers its
--      id, endpoints, relationship, properties, `valid_from` and
--      `created_at`, and NOT `valid_to`, so retiring leaves any signature it
--      carries exactly as true as it was. 391's UPDATE guard does not fire
--      (it watches endpoints, relationship and the act key only);
--   3. (restore) INSERT the replacement: a new id, the original claim as its
--      target, every other column copied from the moved row (source,
--      relationship, properties, labels, `valid_from`, `created_at`),
--      `valid_to` NULL, and UNSIGNED: an attestation is an Ed25519 signature
--      by a writer's key, which SQL cannot make, and the database writes none
--      on its own. Its tenancy is NOT copied: the moved row's tuple is its
--      meet with the moved target (a group-private successor made it
--      group-private), and a copied group tuple between two public endpoints
--      would be kept by the tenancy trigger's no-widening arm and recorded as
--      a declaration nobody made (migrations 413, 260). The INSERT binds the
--      moved row's recorded declaration when it carries one, and the world
--      tuple otherwise, so the trigger derives what a fresh INSERT of the
--      edge on the original claim derives: the meet of the agent and the
--      original claim, with the declaration recorded and kept (it is the
--      tuple where both are public, and is intersected with the meet
--      otherwise, migration 450). Its
--      `writer_group_id` is the session's (none on the migration DSN); the
--      backup row keeps the moved row's. The backup row is the record that
--      the replacement is a repair.
--   4. the POST-RUN SIGNATURE CHECK, in the same transaction: every retired
--      edge's attestation-covered columns, `signature`, `signer_id` and
--      `content_hash` equal its backed-up row (so its signature verifies,
--      or fails, exactly as before), its `valid_to` is this run's; every
--      replacement exists in force, unsigned, with the original target and
--      the moved row's other covered columns, and the tenancy a fresh INSERT
--      derives (no declaration the moved row did not carry); no repaired edge
--      is still in the census. Any difference raises and the whole batch
--      rolls back. The dry run's NOTICEs count the pending restores that
--      carry a declaration and those whose group tuple is re-derived.
--
-- The moved row is kept, retired, as the history of what the cascade did.
-- The backup table is the audit of the repair: keep it until the repair is
-- accepted; the undo reads it.
--
-- Pre-measure (read-only), on the deployed database: run the dry run.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

-- Fail closed on a DSN row-level security filters, and off the maintenance
-- bypass (where 391's INSERT guard would refuse the replacements).
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles
                    WHERE rolname = current_user AND (rolsuper OR rolbypassrls))
       OR NOT public.epigraph_bypass() THEN
        RAISE EXCEPTION 'authored repair: run on the migration (superuser) DSN; % is subject to row-level security on edges and claims', current_user
            USING ERRCODE = '42501';
    END IF;
END $$;

-- The mode, checked before any work: a mistyped flag is an error, never a
-- silent dry run or a silent apply.
DO $$
DECLARE
    v_apply text := lower(COALESCE(NULLIF(current_setting('authored_repair.apply', true), ''), 'off'));
    v_batch text := COALESCE(NULLIF(current_setting('authored_repair.batch', true), ''), '500');
BEGIN
    IF v_apply NOT IN ('on', 'off') THEN
        RAISE EXCEPTION 'authored repair: authored_repair.apply must be on or off, not %', v_apply
            USING ERRCODE = '22023';
    END IF;
    IF v_batch !~ '^[1-9][0-9]{0,5}$' THEN
        RAISE EXCEPTION 'authored repair: authored_repair.batch must be a whole number from 1 to 999999, not %', v_batch
            USING ERRCODE = '22023';
    END IF;
END $$;

-- 0. What earlier apply batches did (session-local; empty before the first
-- apply). Read here, before the census, so the census can rank a pending row
-- against the repairs already made: the backup table may not exist yet (the
-- dry run creates nothing), and a query cannot name a table that may not
-- exist.
CREATE TEMP TABLE authored_repair_prior (
    edge_id             uuid PRIMARY KEY,
    source_id           uuid NOT NULL,
    moved_target_id     uuid NOT NULL,
    edge_created_at     timestamptz NOT NULL,
    signed              boolean NOT NULL,
    arm                 text NOT NULL,
    cause               text NOT NULL,
    hops                integer,
    original_id         uuid NOT NULL,
    author_match        boolean,
    resolution          text NOT NULL,
    replacement_edge_id uuid
) ON COMMIT DROP;
DO $$
BEGIN
    IF to_regclass('ops_backup.authored_edge_repair_2c06774e') IS NOT NULL THEN
        INSERT INTO authored_repair_prior
        SELECT k.edge_id, k.source_id, k.moved_target_id, k.edge_created_at, k.signed,
               k.arm, k.cause, k.hops, k.original_id, k.author_match, k.resolution,
               k.replacement_edge_id
          FROM ops_backup.authored_edge_repair_2c06774e k;
    END IF;
END $$;

-- 1. The census (session-local, dropped at COMMIT).
CREATE TEMP TABLE authored_repair_census ON COMMIT DROP AS
WITH RECURSIVE
base AS (
    SELECT e.id AS edge_id, e.source_id, e.target_id AS moved_target_id,
           e.created_at AS edge_created_at, (e.signature IS NOT NULL) AS signed,
           e.properties, e.labels, e.declared_owner_group_id AS declared_owner,
           t.created_at AS target_created_at, t.agent_id AS target_author
      FROM public.edges e
      JOIN public.claims t ON t.id = e.target_id
     WHERE e.source_type = 'agent'
       AND e.target_type = 'claim'
       AND e.relationship = 'AUTHORED'
       AND (e.valid_to IS NULL OR e.valid_to > now())
       AND NOT COALESCE(e.properties ->> 'corroboration' = 'true', false)
       AND NOT COALESCE(e.properties ->> 'was_created' = 'false', false)
       AND NOT COALESCE(e.properties ? 'supersede_act', false)
),
moved AS (
    SELECT b.* FROM base b
     WHERE b.target_created_at >= b.edge_created_at + interval '1 second'
),
walk (edge_id, node, node_created_at, node_author, first_kind, hops, path) AS (
    SELECT m.edge_id, m.moved_target_id, m.target_created_at, m.target_author,
           NULL::text, 0, ARRAY[m.moved_target_id]
      FROM moved m
    UNION ALL
    SELECT w.edge_id, h.pred_id, h.pred_created_at, h.pred_author,
           COALESCE(w.first_kind, h.kind), w.hops + 1, w.path || h.pred_id
      FROM walk w
      JOIN moved m ON m.edge_id = w.edge_id
      CROSS JOIN LATERAL (
          -- supersede: the node supersedes an OLDER claim, no dedup/merge mark.
          SELECT p.id AS pred_id, p.created_at AS pred_created_at,
                 p.agent_id AS pred_author, 'supersede'::text AS kind
            FROM public.claims n
            JOIN public.claims p ON p.id = n.supersedes
           WHERE n.id = w.node
             AND p.created_at < n.created_at
             AND NOT COALESCE(n.properties ->> 'deduped_into' = p.id::text, false)
             AND NOT COALESCE(n.retired_kind IN ('identity', 'merge'), false)
             AND NOT COALESCE((p.properties -> 'merge' -> 'merged_from') ? n.id::text, false)
             AND NOT EXISTS (SELECT 1 FROM public.edges i
                              WHERE i.source_id = n.id AND i.source_type = 'claim'
                                AND i.target_id = p.id AND i.target_type = 'claim'
                                AND lower(i.relationship::text) = 'same_as'
                                AND i.properties ? 'dedup')
          UNION ALL
          -- dedup: a marked duplicate retired into the node.
          SELECT d.id, d.created_at, d.agent_id, 'dedup'
            FROM public.claims d
           WHERE d.supersedes = w.node
             AND (COALESCE(d.properties ->> 'deduped_into' = w.node::text, false)
                  OR COALESCE(d.retired_kind = 'identity', false)
                  OR EXISTS (SELECT 1 FROM public.edges i
                              WHERE i.source_id = d.id AND i.source_type = 'claim'
                                AND i.target_id = w.node AND i.target_type = 'claim'
                                AND lower(i.relationship::text) = 'same_as'
                                AND i.properties ? 'dedup'))
          UNION ALL
          -- consolidate: a merge source retired into the node.
          SELECT s.id, s.created_at, s.agent_id, 'consolidate'
            FROM public.claims s
            JOIN public.claims n ON n.id = w.node
           WHERE s.supersedes = w.node
             AND (COALESCE((n.properties -> 'merge' -> 'merged_from') ? s.id::text, false)
                  OR COALESCE(s.retired_kind = 'merge', false))
             AND NOT COALESCE(s.properties ->> 'deduped_into' = w.node::text, false)
             AND NOT COALESCE(s.retired_kind = 'identity', false)
      ) h
     WHERE w.node_created_at >= m.edge_created_at + interval '1 second'
       AND w.hops < 64
       AND NOT h.pred_id = ANY (w.path)
),
cands AS (
    -- Nodes that existed when the edge was written: the claims it may have
    -- been written to. One row per (edge, node); the first-hop kind of the
    -- shortest path to it.
    SELECT DISTINCT ON (w.edge_id, w.node)
           w.edge_id, w.node, w.node_author, w.first_kind, w.hops
      FROM walk w
      JOIN moved m ON m.edge_id = w.edge_id
     WHERE w.hops > 0
       AND w.node_created_at < m.edge_created_at + interval '1 second'
     ORDER BY w.edge_id, w.node, w.hops, w.first_kind
),
pick AS (
    SELECT m.edge_id,
           count(c.node) AS n_all,
           count(c.node) FILTER (WHERE c.node_author = m.source_id) AS n_author
      FROM moved m
      LEFT JOIN cands c ON c.edge_id = m.edge_id
     GROUP BY m.edge_id
),
chosen AS (
    -- The original is the ONE candidate the edge's source wrote. A candidate
    -- another agent wrote is never chosen: restoring onto it would credit the
    -- source with that agent's claim.
    SELECT p.edge_id, c.node AS original_id, c.first_kind, c.hops,
           (c.node_author = m.source_id) AS author_match
      FROM pick p
      JOIN moved m ON m.edge_id = p.edge_id
      JOIN cands c ON c.edge_id = p.edge_id
     WHERE p.n_author = 1 AND c.node_author = m.source_id
),
staged AS (
    -- Every resolution that depends on the row alone. `clean` and `reserved`
    -- rows are restorable; which of them restores is decided per
    -- (source, original) below.
    SELECT m.edge_id, m.source_id, m.moved_target_id, m.edge_created_at, m.signed,
           COALESCE(ch.first_kind,
                    (SELECT CASE WHEN count(DISTINCT c.first_kind) = 1
                                 THEN min(c.first_kind) ELSE 'unknown' END
                       FROM cands c WHERE c.edge_id = m.edge_id AND p.n_all > 0),
                    'unknown') AS cause,
           ch.hops, ch.original_id, ch.author_match,
           -- Every candidate the walk found and its author, in candidate-id
           -- order: reported on the rows an operator decides by hand, never
           -- an input to the resolution or to `original_id`.
           (SELECT array_agg(c.node ORDER BY c.node)
              FROM cands c WHERE c.edge_id = m.edge_id) AS candidate_ids,
           (SELECT array_agg(c.node_author ORDER BY c.node)
              FROM cands c WHERE c.edge_id = m.edge_id) AS candidate_authors,
           CASE
               -- The edge already sits on a claim its source wrote: retiring
               -- it would strip true authorship (a supersede that carried A's
               -- edge onto A's own successor leaves the successor with no
               -- other AUTHORED edge). Never applied, whatever the walk finds.
               WHEN m.target_author = m.source_id THEN 'own_claim'
               -- The sole candidate original was written by another agent.
               WHEN ch.original_id IS NULL AND p.n_author = 0 AND p.n_all = 1 THEN 'author_mismatch'
               WHEN ch.original_id IS NULL AND p.n_all > 1 THEN 'ambiguous'
               WHEN ch.original_id IS NULL THEN 'no_original'
               WHEN NOT (public.validate_edge_reference(m.source_id, 'agent')
                         AND public.validate_edge_reference(m.moved_target_id, 'claim')
                         AND public.validate_edge_reference(ch.original_id, 'claim')) THEN 'dangling'
               -- The source already holds an AUTHORED edge on the original
               -- that is neither another repairable moved edge nor a
               -- replacement an earlier batch of this repair wrote (counting
               -- that one would turn a reserved_marker sibling into
               -- retire_only between batches and change the fingerprint). An
               -- own_claim edge counts: it is never retired.
               WHEN EXISTS (SELECT 1 FROM public.edges o
                             WHERE o.source_id = m.source_id AND o.source_type = 'agent'
                               AND o.target_id = ch.original_id AND o.target_type = 'claim'
                               AND o.relationship = 'AUTHORED'
                               AND (o.valid_to IS NULL OR o.valid_to > now())
                               AND o.id <> m.edge_id
                               AND NOT EXISTS (SELECT 1 FROM moved mm
                                                WHERE mm.edge_id = o.id
                                                  AND mm.target_author IS DISTINCT FROM mm.source_id)
                               AND NOT EXISTS (SELECT 1 FROM authored_repair_prior pr
                                                WHERE pr.replacement_edge_id = o.id))
                    THEN 'retire_only'
               -- A recorded declaration is kept by a fresh INSERT, and since
               -- 450 between private endpoints too, intersected with their
               -- meet. Onto an original (or from an agent) that is no longer
               -- public it can need a third group, and the INSERT is then
               -- refused (TEN07) with its whole batch. Never applied.
               WHEN m.declared_owner IS NOT NULL
                    AND NOT ((SELECT n.v FROM public.epigraph_node_tenancy(m.source_id, 'agent') n) = 'public'
                             AND (SELECT n.v FROM public.epigraph_node_tenancy(ch.original_id, 'claim') n) = 'public')
                    THEN 'declared_private'
               WHEN m.properties ?| ARRAY['dedup', 'created_claim', 'ingest_authors',
                                          'ingested_by', 'replaces_author', 'ingest_written']
                    OR EXISTS (SELECT 1 FROM unnest(m.labels) l WHERE l LIKE 'epigraph:%')
                    THEN 'reserved'
               ELSE 'clean'
           END AS stage
      FROM moved m
      JOIN pick p ON p.edge_id = m.edge_id
      LEFT JOIN chosen ch ON ch.edge_id = m.edge_id
),
restorer AS (
    -- One replacement per (source, original). A row an earlier batch
    -- restored keeps that role; otherwise the clean row with the lowest edge
    -- id restores and its siblings retire only. Batches take rows in edge-id
    -- order, so the restoring row is applied no later than its siblings, and
    -- a row's resolution is the same whatever the batch size and however many
    -- batches already ran: every batch takes the dry run's fingerprint.
    SELECT DISTINCT ON (x.source_id, x.original_id)
           x.source_id, x.original_id, x.edge_id
      FROM (SELECT s.source_id, s.original_id, s.edge_id, 1 AS rank_
              FROM staged s WHERE s.stage = 'clean'
            UNION ALL
            SELECT pr.source_id, pr.original_id, pr.edge_id, 0
              FROM authored_repair_prior pr WHERE pr.resolution = 'restore') x
     ORDER BY x.source_id, x.original_id, x.rank_, x.edge_id
),
target_newer AS (
    SELECT s.edge_id, s.source_id, s.moved_target_id, s.edge_created_at, s.signed,
           'target_newer'::text AS arm,
           s.cause, s.hops, s.original_id, s.author_match,
           CASE s.stage
               WHEN 'clean' THEN CASE WHEN r.edge_id = s.edge_id THEN 'restore'
                                      ELSE 'retire_only' END
               WHEN 'reserved' THEN 'reserved_marker'
               ELSE s.stage
           END AS resolution,
           CASE WHEN s.stage IN ('author_mismatch', 'ambiguous') THEN s.candidate_ids END
               AS candidate_ids,
           CASE WHEN s.stage IN ('author_mismatch', 'ambiguous') THEN s.candidate_authors END
               AS candidate_authors
      FROM staged s
      LEFT JOIN restorer r ON r.source_id = s.source_id AND r.original_id = s.original_id
),
older_survivor AS (
    SELECT b.edge_id, b.source_id, b.moved_target_id, b.edge_created_at, b.signed,
           'older_survivor'::text AS arm,
           (array_agg(r.kind ORDER BY r.kind))[1] AS cause,
           1 AS hops,
           CASE WHEN count(DISTINCT r.id) = 1 THEN min(r.id::text)::uuid END AS original_id,
           true AS author_match,
           'report_only'::text AS resolution,
           NULL::uuid[] AS candidate_ids,
           NULL::uuid[] AS candidate_authors
      FROM base b
      JOIN LATERAL (
          SELECT r.id,
                 CASE WHEN COALESCE((t.properties -> 'merge' -> 'merged_from') ? r.id::text, false)
                           OR COALESCE(r.retired_kind = 'merge', false)
                      THEN 'consolidate' ELSE 'dedup' END AS kind
            FROM public.claims r
            JOIN public.claims t ON t.id = b.moved_target_id
           WHERE r.supersedes = b.moved_target_id
             AND r.agent_id = b.source_id
             AND (COALESCE(r.properties ->> 'deduped_into' = t.id::text, false)
                  OR COALESCE(r.retired_kind IN ('identity', 'merge'), false)
                  OR COALESCE((t.properties -> 'merge' -> 'merged_from') ? r.id::text, false)
                  OR EXISTS (SELECT 1 FROM public.edges i
                              WHERE i.source_id = r.id AND i.source_type = 'claim'
                                AND i.target_id = t.id AND i.target_type = 'claim'
                                AND lower(i.relationship::text) = 'same_as'
                                AND i.properties ? 'dedup'))
             AND NOT EXISTS (SELECT 1 FROM public.edges o
                              WHERE o.source_id = b.source_id AND o.source_type = 'agent'
                                AND o.target_id = r.id AND o.target_type = 'claim'
                                AND o.relationship = 'AUTHORED'
                                AND (o.valid_to IS NULL OR o.valid_to > now()))
      ) r ON true
     WHERE b.target_created_at < b.edge_created_at + interval '1 second'
       AND b.target_author IS DISTINCT FROM b.source_id
     GROUP BY b.edge_id, b.source_id, b.moved_target_id, b.edge_created_at, b.signed
)
SELECT t.*, 'pending'::text AS state FROM target_newer t
UNION ALL
SELECT o.*, 'pending'::text AS state FROM older_survivor o;

-- Rows an earlier apply batch repaired: their moved edge is retired, so the
-- census above no longer sees them; the backup table does.
INSERT INTO authored_repair_census
       (edge_id, source_id, moved_target_id, edge_created_at, signed, arm, cause, hops,
        original_id, author_match, resolution, state)
SELECT k.edge_id, k.source_id, k.moved_target_id, k.edge_created_at, k.signed,
       k.arm, k.cause, k.hops, k.original_id, k.author_match, k.resolution, 'done'
  FROM authored_repair_prior k
 WHERE NOT EXISTS (SELECT 1 FROM authored_repair_census c WHERE c.edge_id = k.edge_id);

-- 2. Report, and (apply only) one batch.
DO $$
DECLARE
    v_apply   boolean := lower(COALESCE(NULLIF(current_setting('authored_repair.apply', true), ''), 'off')) = 'on';
    v_expect  text := COALESCE(current_setting('authored_repair.census', true), '');
    v_batch   integer := COALESCE(NULLIF(current_setting('authored_repair.batch', true), ''), '500')::integer;
    v_fp      text;
    v_row     record;
    v_done    bigint;
    v_left    bigint;
    v_bad     bigint;
BEGIN
    -- The authorship invariant, in both modes: a row the repair may write
    -- (restore, retire_only) or would write but for its marker
    -- (reserved_marker) moves the credit from a claim its source did NOT
    -- write back onto one it DID. Anything else is a census defect: refuse
    -- before reporting a fingerprint an apply could take.
    SELECT count(*) INTO v_bad
      FROM authored_repair_census c
      LEFT JOIN public.claims t ON t.id = c.moved_target_id
      LEFT JOIN public.claims o ON o.id = c.original_id
     WHERE c.state = 'pending'
       AND c.resolution IN ('restore', 'retire_only', 'reserved_marker')
       AND (c.author_match IS NOT TRUE
            OR o.agent_id IS DISTINCT FROM c.source_id
            OR t.agent_id IS NOT DISTINCT FROM c.source_id);
    IF v_bad > 0 THEN
        RAISE EXCEPTION 'authored repair: % repairable rows do not move a credit from a claim their source did not write onto one it did (nothing written)', v_bad
            USING ERRCODE = 'XX000';
    END IF;

    SELECT COALESCE(md5(string_agg(c.edge_id::text || ':' || COALESCE(c.original_id::text, '-')
                                   || ':' || c.resolution
                                   || ':' || COALESCE(c.author_match::text, '-')
                                   || ':' || COALESCE(array_to_string(c.candidate_ids, '|', '-'), '-')
                                   || ':' || COALESCE(array_to_string(c.candidate_authors, '|', '-'), '-'),
                                   ',' ORDER BY c.edge_id)), md5(''))
      INTO v_fp FROM authored_repair_census c;

    FOR v_row IN
        SELECT c.arm, c.cause, c.resolution, count(*) AS n,
               count(*) FILTER (WHERE c.state = 'done') AS done,
               count(*) FILTER (WHERE c.signed) AS signed
          FROM authored_repair_census c
         GROUP BY 1, 2, 3 ORDER BY 1 DESC, 2, 3
    LOOP
        RAISE NOTICE 'authored repair census: arm % cause % resolution %: % rows (% done, % signed)',
            v_row.arm, v_row.cause, v_row.resolution, v_row.n, v_row.done, v_row.signed;
    END LOOP;
    -- The replacements' tenancy (step 3): how many pending restores carry a
    -- declaration (kept: the agent and the original are public, or the row
    -- would read declared_private), and how many moved rows are group-private
    -- only because their moved target is (re-derived from the original, which
    -- may make the restored credit public again).
    SELECT count(*) FILTER (WHERE e.declared_owner_group_id IS NOT NULL),
           count(*) FILTER (WHERE e.declared_owner_group_id IS NULL AND e.visibility = 'group')
      INTO v_done, v_left
      FROM authored_repair_census c
      JOIN public.edges e ON e.id = c.edge_id
     WHERE c.state = 'pending' AND c.resolution = 'restore';
    RAISE NOTICE 'authored repair tenancy: % pending restores carry a declaration (kept); % carry a derived group tuple the replacement re-derives from the original claim',
        v_done, v_left;
    -- The report-only rows that need a per-row operator decision.
    SELECT count(*) FILTER (WHERE c.resolution = 'own_claim'),
           count(*) FILTER (WHERE c.resolution = 'author_mismatch')
      INTO v_done, v_left
      FROM authored_repair_census c
     WHERE c.state = 'pending';
    RAISE NOTICE 'authored repair report only: % own_claim (the edge sits on a claim its source wrote; never retired), % author_mismatch (the sole candidate original was written by another agent; never restored); each needs a per-row operator decision',
        v_done, v_left;
    RAISE NOTICE 'authored repair census fingerprint: %', v_fp;

    IF NOT v_apply THEN
        RAISE NOTICE 'authored repair: DRY RUN, nothing written. To apply one batch: authored_repair.apply=on authored_repair.census=%', v_fp;
        RETURN;
    END IF;

    IF v_expect <> v_fp THEN
        RAISE EXCEPTION 'authored repair: the census fingerprint is % but authored_repair.census is "%"; run the dry run and apply exactly what it reported (nothing written)',
            v_fp, v_expect
            USING ERRCODE = '55000';
    END IF;

    CREATE SCHEMA IF NOT EXISTS ops_backup;
    REVOKE ALL ON SCHEMA ops_backup FROM PUBLIC;
    CREATE TABLE IF NOT EXISTS ops_backup.authored_edge_repair_2c06774e (
        edge_id             uuid PRIMARY KEY,
        source_id           uuid NOT NULL,
        moved_target_id     uuid NOT NULL,
        edge_created_at     timestamptz NOT NULL,
        signed              boolean NOT NULL,
        arm                 text NOT NULL,
        cause               text NOT NULL,
        hops                integer,
        original_id         uuid NOT NULL,
        author_match        boolean NOT NULL CHECK (author_match IS TRUE),
        resolution          text NOT NULL CHECK (resolution IN ('restore', 'retire_only')),
        edge_row            jsonb NOT NULL,
        replacement_edge_id uuid,
        repaired_at         timestamptz NOT NULL,
        CHECK ((resolution = 'restore') = (replacement_edge_id IS NOT NULL))
    );
    REVOKE ALL ON ops_backup.authored_edge_repair_2c06774e FROM PUBLIC;

    -- The batch: pending repairable rows, locked, still exactly as censused.
    -- (PL/pgSQL substitutes variables only in DML, so not in CREATE ... AS.)
    CREATE TEMP TABLE authored_repair_batch (LIKE authored_repair_census) ON COMMIT DROP;
    INSERT INTO authored_repair_batch
    SELECT c.*
      FROM authored_repair_census c
     WHERE c.state = 'pending' AND c.resolution IN ('restore', 'retire_only')
       AND c.author_match IS TRUE
     ORDER BY c.edge_id
     LIMIT v_batch;
    PERFORM 1 FROM public.edges e JOIN authored_repair_batch b ON b.edge_id = e.id
       ORDER BY e.id FOR UPDATE OF e;
    SELECT count(*) INTO v_bad
      FROM authored_repair_batch b
      LEFT JOIN public.edges e ON e.id = b.edge_id
     WHERE e.id IS NULL OR e.target_id <> b.moved_target_id
        OR NOT (e.valid_to IS NULL OR e.valid_to > now());
    IF v_bad > 0 THEN
        RAISE EXCEPTION 'authored repair: % batch edges changed between the census and the lock; re-run the dry run (nothing written)', v_bad
            USING ERRCODE = '40001';
    END IF;

    -- (1) backup.
    INSERT INTO ops_backup.authored_edge_repair_2c06774e
        (edge_id, source_id, moved_target_id, edge_created_at, signed, arm, cause, hops,
         original_id, author_match, resolution, edge_row, replacement_edge_id, repaired_at)
    SELECT b.edge_id, b.source_id, b.moved_target_id, b.edge_created_at, b.signed, b.arm,
           b.cause, b.hops, b.original_id, b.author_match, b.resolution, to_jsonb(e),
           CASE WHEN b.resolution = 'restore' THEN gen_random_uuid() END, now()
      FROM authored_repair_batch b
      JOIN public.edges e ON e.id = b.edge_id;

    -- (2) retire the moved edge: valid_to only.
    UPDATE public.edges e
       SET valid_to = now()
      FROM authored_repair_batch b
     WHERE e.id = b.edge_id;

    -- (3) the replacement on the original claim, unsigned. Its tenancy is
    -- what a fresh INSERT of the edge derives, never the moved row's tuple:
    -- that tuple is the meet with the MOVED target (a group-private successor
    -- makes it group-private), and a group tuple bound between two public
    -- endpoints is kept by the tenancy trigger's no-widening arm and recorded
    -- as a declaration (migrations 413 and 260). So the INSERT binds the
    -- moved row's DECLARATION when it has one (260 carries it unchanged
    -- across a re-point) and the world tuple otherwise, which leaves the
    -- trigger to derive the meet of the agent and the original claim.
    INSERT INTO public.edges
    SELECT (jsonb_populate_record(NULL::public.edges,
                k.edge_row || jsonb_build_object(
                    'id', k.replacement_edge_id,
                    'target_id', k.original_id,
                    'valid_to', NULL,
                    'signature', NULL,
                    'signer_id', NULL,
                    'content_hash', NULL,
                    'visibility', CASE WHEN k.edge_row ->> 'declared_owner_group_id' IS NULL
                                       THEN 'public' ELSE 'group' END,
                    'owner_group_id', COALESCE(k.edge_row -> 'declared_owner_group_id',
                                               to_jsonb('00000000-0000-0000-0000-000000000000'::uuid)),
                    'co_owner_group_id', k.edge_row -> 'declared_co_owner_group_id',
                    'declared_owner_group_id', NULL,
                    'declared_co_owner_group_id', NULL,
                    'writer_group_id', NULL))).*
      FROM ops_backup.authored_edge_repair_2c06774e k
      JOIN authored_repair_batch b ON b.edge_id = k.edge_id
     WHERE k.resolution = 'restore';

    -- (4) the post-run signature check.
    SELECT count(*) INTO v_bad
      FROM ops_backup.authored_edge_repair_2c06774e k
      JOIN authored_repair_batch b ON b.edge_id = k.edge_id
      LEFT JOIN public.edges e ON e.id = k.edge_id
     WHERE e.id IS NULL
        OR e.valid_to IS DISTINCT FROM k.repaired_at
        OR jsonb_build_object(
               'id', e.id, 'source_id', e.source_id, 'source_type', e.source_type,
               'target_id', e.target_id, 'target_type', e.target_type,
               'relationship', e.relationship, 'properties', e.properties,
               'valid_from', e.valid_from, 'created_at', e.created_at,
               'signature', e.signature, 'signer_id', e.signer_id,
               'content_hash', e.content_hash)
           IS DISTINCT FROM
           jsonb_build_object(
               'id', k.edge_row -> 'id', 'source_id', k.edge_row -> 'source_id',
               'source_type', k.edge_row -> 'source_type',
               'target_id', k.edge_row -> 'target_id',
               'target_type', k.edge_row -> 'target_type',
               'relationship', k.edge_row -> 'relationship',
               'properties', k.edge_row -> 'properties',
               'valid_from', k.edge_row -> 'valid_from',
               'created_at', k.edge_row -> 'created_at',
               'signature', k.edge_row -> 'signature',
               'signer_id', k.edge_row -> 'signer_id',
               'content_hash', k.edge_row -> 'content_hash');
    IF v_bad > 0 THEN
        RAISE EXCEPTION 'authored repair: post-run check: % retired edges differ from their backup in an attested column or signature (batch rolled back)', v_bad
            USING ERRCODE = 'XX000';
    END IF;
    SELECT count(*) INTO v_bad
      FROM ops_backup.authored_edge_repair_2c06774e k
      JOIN authored_repair_batch b ON b.edge_id = k.edge_id
     WHERE k.resolution = 'restore'
       AND NOT EXISTS (
           SELECT 1 FROM public.edges r
            WHERE r.id = k.replacement_edge_id
              AND r.source_id = k.source_id AND r.source_type = 'agent'
              AND r.target_id = k.original_id AND r.target_type = 'claim'
              AND r.relationship = 'AUTHORED'
              AND r.properties = k.edge_row -> 'properties'
              AND r.created_at = (k.edge_row ->> 'created_at')::timestamptz
              AND r.valid_from IS NOT DISTINCT FROM (k.edge_row ->> 'valid_from')::timestamptz
              AND r.valid_to IS NULL
              AND r.signature IS NULL AND r.content_hash IS NULL);
    IF v_bad > 0 THEN
        RAISE EXCEPTION 'authored repair: post-run check: % replacements are missing or differ from the moved edge (batch rolled back)', v_bad
            USING ERRCODE = 'XX000';
    END IF;
    -- The replacement's tenancy is the one a fresh agent -> claim INSERT
    -- derives (413's meet for a structural edge; the declaration when the
    -- moved row carried one; since 450 it is recorded on a private endpoint
    -- too, where the tuple is the meet with a declared group it does not name
    -- added as the co-owner), and it records no declaration the moved row did
    -- not carry. This restates the trigger's
    -- rule for this one edge shape: if the trigger's rule ever changes, the
    -- check raises and the batch rolls back (fail closed).
    SELECT count(*) INTO v_bad
      FROM ops_backup.authored_edge_repair_2c06774e k
      JOIN authored_repair_batch b ON b.edge_id = k.edge_id
      JOIN public.edges r ON r.id = k.replacement_edge_id
      CROSS JOIN LATERAL public.epigraph_node_tenancy(r.source_id, 'agent') sn
      CROSS JOIN LATERAL public.epigraph_node_tenancy(r.target_id, 'claim') tn
      CROSS JOIN LATERAL (
          SELECT (k.edge_row ->> 'declared_owner_group_id')::uuid AS dg,
                 (k.edge_row ->> 'declared_co_owner_group_id')::uuid AS dco
      ) d
      CROSS JOIN LATERAL (
          SELECT CASE WHEN sn.v = 'public' THEN tn.g ELSE sn.g END AS g,
                 CASE WHEN sn.v <> 'public' AND tn.v <> 'public' AND sn.g <> tn.g
                      THEN tn.g END AS co
      ) m
      CROSS JOIN LATERAL (
          SELECT CASE
                     WHEN d.dg IS NOT NULL AND sn.v = 'public' AND tn.v = 'public'
                          THEN ROW('group', d.dg, d.dco, d.dg, d.dco)
                     -- 450. The agent end is public or the agent's own scope;
                     -- a declaration with no room beside the meet refused the
                     -- INSERT (TEN07) before this check.
                     WHEN d.dg IS NOT NULL
                          THEN ROW('group', m.g,
                                   COALESCE(m.co, NULLIF(d.dg, m.g), NULLIF(d.dco, m.g)),
                                   d.dg, d.dco)
                     WHEN sn.v = 'public' AND tn.v = 'public'
                          THEN ROW('public', '00000000-0000-0000-0000-000000000000'::uuid,
                                   NULL::uuid, NULL::uuid, NULL::uuid)
                     WHEN sn.v = 'public' THEN ROW('group', tn.g, NULL::uuid, NULL::uuid, NULL::uuid)
                     WHEN tn.v = 'public' OR sn.g = tn.g
                          THEN ROW('group', sn.g, NULL::uuid, NULL::uuid, NULL::uuid)
                     ELSE ROW('group', sn.g, tn.g, NULL::uuid, NULL::uuid)
                 END::text AS want
      ) x
     WHERE k.resolution = 'restore'
       AND ROW(r.visibility::text, r.owner_group_id, r.co_owner_group_id,
               r.declared_owner_group_id, r.declared_co_owner_group_id)::text
           IS DISTINCT FROM x.want;
    IF v_bad > 0 THEN
        RAISE EXCEPTION 'authored repair: post-run check: % replacements carry a tenancy a fresh INSERT would not derive (batch rolled back)', v_bad
            USING ERRCODE = 'XX000';
    END IF;
    SELECT count(*) INTO v_bad
      FROM authored_repair_batch b
      JOIN public.edges e ON e.id = b.edge_id
     WHERE e.valid_to IS NULL OR e.valid_to > now();
    IF v_bad > 0 THEN
        RAISE EXCEPTION 'authored repair: post-run check: % repaired edges are still in force (batch rolled back)', v_bad
            USING ERRCODE = 'XX000';
    END IF;

    UPDATE authored_repair_census c SET state = 'done'
      FROM authored_repair_batch b WHERE b.edge_id = c.edge_id;
    SELECT count(*) INTO v_done FROM authored_repair_batch;
    SELECT count(*) INTO v_left FROM authored_repair_census c
     WHERE c.state = 'pending' AND c.resolution IN ('restore', 'retire_only')
       AND c.author_match IS TRUE;
    RAISE NOTICE 'authored repair: APPLIED one batch of % edges (post-run check passed); % repairable edges remain', v_done, v_left;
END $$;

-- 3. The list (one row per census edge), with the fingerprint.
SELECT c.edge_id, c.source_id, c.moved_target_id, c.edge_created_at, c.signed, c.arm,
       c.cause, c.hops, c.original_id, c.author_match, c.resolution,
       c.candidate_ids, c.candidate_authors, c.state,
       (SELECT COALESCE(md5(string_agg(x.edge_id::text || ':' || COALESCE(x.original_id::text, '-')
                                       || ':' || x.resolution
                                       || ':' || COALESCE(x.author_match::text, '-')
                                       || ':' || COALESCE(array_to_string(x.candidate_ids, '|', '-'), '-')
                                       || ':' || COALESCE(array_to_string(x.candidate_authors, '|', '-'), '-'),
                                       ',' ORDER BY x.edge_id)), md5(''))
          FROM authored_repair_census x) AS census_fingerprint
  FROM authored_repair_census c
 ORDER BY c.arm DESC, c.cause, c.resolution, c.edge_id;

COMMIT;

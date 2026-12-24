# theme-v2 prod promotion runbook

Status as of 2026-08-19. Supersedes the "promote theme-v2" backlog claim
`c1b7dd8a-0b0a-4573-a8b5-9b37d3be9585`, which is stale on two points.

Step 1 has been RUN. Step 2 has NOT. See "Current state" below before acting.

## What the backlog claim got wrong

1. **"dev->main promotion PR not done."** It is done. Every theme-v2 artefact is on
   `origin/main` at `7cd5eeef`: `scripts/project_to_themes.py`, `theme_pipeline.py`,
   `cluster_claims.py`, `refine_clusters.py`, `label_themes_llm.py`,
   `maintain_themes.py`, `theme_lib.py`, and `migrations/051_formalize_cluster_labels.sql`.
   It went over in the #280 dev->main promotion. `origin/dev` is currently 2 commits
   ahead of main and contains none of it.
2. **"do NOT apply migration 051 to prod before the binary ships it."** Moot —
   051 is already applied in prod (`_sqlx_migrations` runs through 059).

The "VM has NO active swap" constraint is also stale: 4 GB of swap was added
2026-07-21. The 7.6 GB ceiling itself still stands.

## Current state (measured 2026-08-19, not assumed)

| Thing | Value |
|---|---|
| `claim_themes` rows | **209**, all semantically labelled |
| `auto-NN` labels | **0** |
| `claims.theme_id` populated | **330,529** of 462,923 |
| Claims with an embedding | 330,750 (this is the themable ceiling, not 462k) |
| Embedding dim | 1536 (`claim_themes.centroid`) |
| `claim_themes.centroid` NULL | **0** |
| `claim_themes.centroid_3072` NULL | 209 — benign, see below |
| Largest theme | 7,951 ("Bone anatomy and joint articulation") = **2.41%** of the themed corpus |
| Top-7 share | 13.68% (45,213 claims) |
| Themes >= 8,000 claims | **0** |
| Themes under 2,000 claims | 161, smallest 78 |
| `claim_clusters` | 339,640 rows across TWO runs |
| Current run | `16138781-156b-4e12-9b1d-27f6ae8f9e8b` — 330,530 rows, 210 cluster ids, 2026-08-17 to 2026-08-19 |
| Legacy run | `8ecaa839-b737-4332-bdab-2b18c115866a` — 9,110 rows, 8 clusters, 2026-03-27 |

Two things the earlier version of this file got wrong: `claim_clusters` was never
"191,891 rows all under one run" — the March run is 9,110 rows — and the corpus is no
longer the 500-claim `auto-NN` toy sample.

`centroid_3072` being NULL everywhere breaks nothing: online recall and search
(`crates/epigraph-api/src/routes/search.rs`, MCP `recall_with_context`, and the engine's
theme and diverse reads) read the 1536-d `centroid` / `embedding` only, and refuse
`centroid_dim=3072` (HTTP 400 / MCP invalid params). The 3072-d columns are
offline-only (backlog c54590e7): their only writer is `epigraph-cli reembed`, so a
re-embed fills them for offline comparison and clustering, never for an online read.

The 330,530-vs-330,529 gap is not loss: the run has 210 distinct `cluster_id`s and
`cluster_id = 0` is a singleton that received no theme row. No cluster row in that run
points at a deleted claim.

## Why diverse recall was dead, and is not any more

`recall()` already accepts `diverse: bool` (`crates/epigraph-mcp/src/tools/recall.rs`,
the `pub diverse: Option<bool>` field) and mirrors `POST /api/v1/search/semantic?diverse=true`.
The wiring was always **code-complete**. The REST handler gates on themes existing —
in `crates/epigraph-api/src/routes/search.rs`, search for the comment
`// Only enter diverse mode if themes have been populated` and the `if !themes.is_empty()`
guard immediately under it. With 500 claims themed across 16 generic labels, that
path fell back to flat ANN. The feature was DATA-blocked, never code-blocked.

With 209 populated themes the guard now passes, and `diverse=true` returns results
spread across multiple themes for a query flat search answers from one.

**Populating themes properly was the whole fix.** No code change was required to make
recall-diverse call the themes.

## Step 1 — full-corpus grow (DONE 2026-08-17, re-run 2026-08-19; kept for the next rebuild)

Claude Code's auto-mode classifier refuses both `systemd-run` and the live prod write,
which is the same gate recorded in claim `aabbb75c`. Run this yourself:

```bash
MAINTENANCE_DATABASE_URL="$(sudo sed -n 's/^MAINTENANCE_DATABASE_URL=//p' /etc/epiclaw/epigraph-maintenance.env)" \
systemd-run --user --scope -p MemoryMax=1900M \
  --working-directory=<checkout> \
  python3 scripts/theme_pipeline.py grow --batch-size 2000 --target-k 72 --max-size 8000
```

- `--i-understand-full-rebuild` is **required** whenever `claim_themes` is not
  empty, and its consequences are the point of this step: see "A projection is a
  full rebuild" below. Without it, `grow` refuses before it clusters anything,
  printing the theme count and the rows the cascade would drop. With it, run the
  rebuild steps the projection prints once `grow` finishes.
- `--max-size 8000` is **required**, and requires the fix in PR #393
  (`fix/theme-split-oversized`). Without it the 2026-08-17 run produced six themes
  holding the bulk of the corpus, the largest 51,772 claims (15.7%). See "Why the
  first run failed".
- `--batch-size 2000` is **required**. The default is 20000, which is the value that
  caused a global OOM in the 2026-06 run.
- `MemoryMax=1900M` is required for the same reason: this box also runs
  epigraph-postgres and epigraph-api, and the OOM killer will not pick politely.
- Expect roughly 40 minutes for the base assign (166 batches of 2000), plus the
  split/grow iterations, plus LLM labelling.
- Chain: base k-means (UMAP-32, silhouette-selected k in 8..20) -> split clusters that
  are high-variance **or** at/over `--max-size`, continuing past `target_k` while any
  cluster is oversized -> `project_to_themes.project_run` -> `label_themes_llm.py --relabel-all`.
  The 2026-08-19 run settled at k=209 from a target of 72; that is expected — `target_k`
  is a floor, not a ceiling.

**Run every theme script as the maintenance role.** `claims` and `claim_clusters`
have FORCED row-level security. Only a member of `epigraph_maintenance` (the
`epigraph_maint_login` DSN, `MAINTENANCE_DATABASE_URL` in
`/etc/epiclaw/epigraph-maintenance.env`) passes `epigraph_bypass()`. The application
DSN in `epigraph-api.env` that earlier versions of this file used now sees, and
updates, only a subset: the projection and the assign "succeed" on part of the
corpus and exit 0. `theme_lib.connect` and `maintenance_dsn()` already prefer
`MAINTENANCE_DATABASE_URL` when it is set. The API's theme routes have the same
limit, and so does `maintain_themes.py`, which calls them:
`/api/v1/themes/assign-unthemed` writes as its caller: it assigns the claims that
caller can write, and a batch that also holds another group's public claim is
refused whole (403), so use the `assign_unthemed_themes` CLI for the corpus.
`/recompute-centroids` answers 501: run `recompute_theme_centroids --apply` on the
maintenance DSN after `maintain_themes.py`, whatever that script returned (it exits
1 when a reassignment was refused, with its other changes written), and report its
exit code afterwards.

Pass the DSN in the environment, never on the command line: argv is visible to
every user through `ps`.

## Restore after a `claim_themes` wipe (no re-clustering)

A wipe of `claim_themes` (historically, a nightly or probe `theme_cluster` call
with `wipe_first=true`; that tool is removed) clears only Model A. The run's `claim_clusters` memberships and
its `cluster_labels` names survive, so the themes come back without UMAP:

1. **Check the run is intact:** `SELECT count(DISTINCT cluster_id), count(*) FROM
   claim_clusters WHERE cluster_run_id = '<run>'`. Make sure its labels are names,
   not `cluster-NN` fallbacks.
2. **Re-project it**, as the maintenance role:
   `python3 scripts/project_to_themes.py --run-id <run>`. One transaction; the
   names come from `cluster_labels`. On an empty `claim_themes` no flag is
   needed. If any theme is left, the projection refuses unless given
   `--i-understand-full-rebuild` (see "A projection is a full rebuild").
3. **Assign the claims embedded since the run** to their nearest theme. Use the
   statement in `ClaimThemeRepository::assign_unthemed_batch`, in batches, as the
   maintenance role. Then recompute each theme's centroid and `claim_count`
   from its members.
4. **Re-run the verify block below.** New claims can push a theme over
   `--max-size`. Split it in place with
   `python3 scripts/split_theme.py --label "<label>" --dry-run`, then without
   `--dry-run`.
5. **Name the placeholders** with a default `python3 scripts/label_themes_llm.py`.
   It relabels `auto-NN`, `cluster-NN` and `cluster-split-...` labels and keeps
   every real name. `--relabel-all` renames everything.

Then run the rebuild steps in the next section: the wipe took the graph
neighbourhoods and the Atlas layout and maps with it, and the new themes have none.

A later re-projection of the same run also undoes steps 3–5, because they do not
write `claim_clusters`.

## A projection is a full rebuild: theme ids are run-scoped

`project_run` (both `project_to_themes.py` and `theme_pipeline.py grow` /
`project`) deletes every `claim_themes` row and mints new theme UUIDs on every
projection. **Theme ids are scoped to one projection.** Nothing may persist a
`claim_themes.id` and expect it to survive one. A consumer that needs the same
theme across projections keys on `properties` (`cluster_run_id`, `cluster_id`,
and `split_part` for split parts). A stored theme id from before a projection
points at nothing afterwards.

The views built per run on theme ids reference `claim_themes` with
`ON DELETE CASCADE`, so the wipe deletes them too:

| Table | What goes |
|---|---|
| `graph_neighborhoods` (and their `claim_neighborhood_membership` and `neighborhood_edges`) | every clustering run's neighbourhoods |
| `atlas_layout_themes` (and their `atlas_layout_theme_links`) | every theme's position in every shared layout run |
| `atlas_map_levels` | every level of every Atlas map, the public map and every team map |

So the projection refuses, before it changes anything, when `claim_themes` is not
empty, unless it is given `--i-understand-full-rebuild`. The refusal and the
confirmed run both print the theme count, the row count of each cascading table,
including the tables that cascade from those (read from the foreign keys in the
catalog, so a later one is listed too), and the maps that lose their levels. A confirmed run then prints the steps below, and the
JSON result carries them as `rebuild_next`.

**Required after every projection**, in order, as the maintenance role (the same
sequence as "After a theme-cap split" in `docs/runbooks/atlas-nightly.md`, plus the
maps):

1. `enqueue_job --job '{"ClusterGraph":{"resolution":1.0,"retain_runs":3}}' --unique`,
   then `drain_jobs` (or wait for `epigraph-jobs-drain.timer`). A new clustering
   run writes neighbourhoods for every theme.
2. `python3 scripts/label_themes_llm.py --neighborhoods`. The new run's
   neighbourhoods carry placeholder labels.
3. `atlas_layout --apply`. A new shared layout run places the new themes.
4. For every map the projection listed (`public`, `team:<group>`), the operator
   build in "Before the first night: the operator build" in
   `docs/runbooks/atlas-nightly.md` (`atlas_meaning export`, compute,
   `atlas_links export`, compute, `atlas_links apply --apply`). `atlas_layout`
   does not write the maps; these builders do. Then
   `atlas_nightly --apply --map <map>`, so the map gets real leaves, positions
   and names before anyone browses it.

Until step 3 the Atlas has no positions for the new themes. Until step 4 each map
is left with a latest run that has no levels.

## Why the first run failed (do not re-derive this)

The 2026-08-17 run passed every check in the verify block below and was still unusable.
The oversized clusters reported p95 centroid distance 0.032–0.065 and mean boundary
0.31–0.44, failing **both** arms of the split trigger `p95 >= 0.5 OR mean_boundary >= 0.5`.
Those distances live in UMAP-32 *normalized* space with `min_dist=0.0`, which collapses a
coherent cluster to ~0.03 spread — the 0.5 threshold is structurally unreachable for
exactly the largest, most coherent clusters. Small clusters wedged between neighbours
reported 0.77–0.83 boundary ratios, so the heuristic split crumbs and never giants.
`stop_reason` compounded it by returning "target_k reached" at k=76 against target 72,
ending the loop before any oversized cluster was examined.

PR #393 adds `DEFAULT_MAX_SIZE = 8000` as an absolute second split trigger and makes
`target_k` a floor (`current_k >= target_k and n_oversized == 0`). **Variance-based
splitting alone is not a sufficient gate — always assert on absolute size.**

`project_run` wipes and rebuilds `claim_themes` inside **one transaction** with an
empty-run guard, so a mid-run failure rolls back to the current state rather than
leaving a hole. Of the clustering data it rebuilds Model A only: `claim_clusters`
(Model B) is untouched, which is why the 2026-08-18 nightly wipe cost only the
projection and the 2026-08-19 re-run could resume from the surviving base run. The
views built on theme ids do not survive it: see "A projection is a full rebuild".

If it dies partway through the base assign — or a wipe destroys `claim_themes` — resume
without redoing it:

```bash
python3 scripts/theme_pipeline.py grow --from-run-id <run_id> --batch-size 2000 --max-size 8000 \
  --i-understand-full-rebuild   # only when claim_themes is not empty
```

### Verify after the run

```sql
-- k is a floor, not a target: 2026-08-19 landed 209 from --target-k 72
SELECT count(*) FROM claim_themes;                                  -- expect >= target_k
SELECT count(*) FILTER (WHERE theme_id IS NOT NULL) FROM claims;    -- expect ~330k
SELECT label, claim_count FROM claim_themes ORDER BY claim_count DESC LIMIT 15;
-- labels must be semantic ("Bacterial Pathogenesis"), NOT auto-NN
SELECT count(*) FROM claim_themes WHERE centroid IS NULL;           -- must be 0

-- THE CHECK THAT THE 2026-08-17 RUN WOULD HAVE FAILED. Do not skip it: every
-- other query above passed on a corpus where six themes held the bulk of it.
SELECT count(*) FROM (
  SELECT theme_id FROM claims WHERE theme_id IS NOT NULL
  GROUP BY theme_id HAVING count(*) >= 8000
) oversized;                                                        -- must be 0

-- and the distribution itself, not just the extremes
SELECT round(100.0 * sum(n) / (SELECT count(*) FROM claims WHERE theme_id IS NOT NULL), 2)
FROM (SELECT count(*) n FROM claims WHERE theme_id IS NOT NULL
      GROUP BY theme_id ORDER BY n DESC LIMIT 7) top7;              -- 2026-08-19: 13.68
```

A NULL centroid breaks pgvector recall, so that check is not optional. Neither is the
oversized check — a passing NULL-centroid check says nothing about whether the themes
are usable.

## Step 2 — rewire the nightly (NOT DONE — the wipe path is still intact)

> **Update (Atlas W9, backlog 1da9ed16):** the replacement is
> `atlas_nightly` on `epigraph-atlas-nightly.timer` (`deploy/systemd/`,
> runbook `docs/runbooks/atlas-nightly.md`). It assigns unthemed embedded
> claims to their nearest theme (the same statement as
> `assign_unthemed_batch`), reports themes over the cap without splitting
> them, and refreshes the Atlas maps incrementally, all on the maintenance
> DSN with no UMAP. Once its timer is enabled, retire the `theme-maintenance`
> task instead of re-enabling it. It does not recompute theme centroids or
> reassign misplaced claims, which `maintain_themes.py` did.

> **Update (backlogs a0ed0180, 90993e95):** the k-means `theme_cluster` path is
> retired, and the MCP tool itself is now removed. It was first kept registered
> only to refuse with a pointer to `scripts/maintain_themes.py`; since backlog
> 90993e95 the name is not served at all, so a call gets the kernel's routing
> refusal (JSON-RPC -32600, "Unknown or unavailable tool 'theme_cluster'", no
> `data`). A re-enabled `theme-maintenance` task can no longer wipe themes
> through the fallback below; it fails loudly instead. Remove the fallback from
> the task's prompt. The two edits below are still needed for the nightly to do
> useful work.

**This step is outstanding.** On 2026-08-18 11:20 UTC the nightly fired against the
completed 76-theme run and replaced it with 16 `auto-NN` rows over 500 claims. The task
has been PAUSED as a stopgap; it has not been fixed. Re-enabling the cron before both
edits below land will destroy the current 209 themes exactly the same way. A pause is
not a fix.

The 4 AM task is `theme-maintenance` in `/var/lib/epiclaw/data/scheduler.db`
(`scheduled_tasks`), cron `0 0 4 * * *`, model `claude-haiku-5-5`, `context_mode=isolated`.
Its prompt says only "find_workflow(goal: 'Run k-means theme maintenance on knowledge
graph claims'), follow the best-matching workflow steps."

That resolution is the bug. `find_workflow` returns `305050d2` — a *pointer* claim whose
goal is a prose description and whose `steps` array is **empty** — and the runner-up
`d32ee4e8` has literal steps `["step-a","step-b","step-c"]`. With no real steps to
follow, the agent falls back to calling the bare `theme_cluster` MCP tool, which then
defaulted to `wipe_first=true` on a 500-claim sample with `label_prefix="auto"`. That is
the nightly wipe, and it is what happened on 2026-08-18. (Since backlog 5abe23de the
tool defaults to `wipe_first=false`, and a wipe needs `claims:admin` and the `"auto"`
prefix; a bare call is now additive, and still not what the nightly should run.)

**The nightly must NOT run `theme_pipeline.py grow`.** It executes in an epiclaw
container capped at 1 GB with `EPICLAW_MAX_CONTAINERS=2`; UMAP over 330k embeddings
there would OOM the host.

Correct split:

- **Nightly (4 AM) = `scripts/maintain_themes.py`.** It runs entirely through
  `/api/v1/themes/*` and `/api/v1/clusters/boundary-claims` — no ML, no direct DB, so
  it is container-safe. It assigns unthemed claims to the nearest existing centroid,
  reassigns misplaced ones by boundary_ratio, auto-splits high-variance themes,
  recomputes only affected centroids, and reports new theme candidates. Cumulative
  growth, no wipe. Needs `EPIGRAPH_TOKEN` with `claims:write` (`claims:admin` for
  cross-owner reassign).
- **Full rebuild = `theme_pipeline.py grow --i-understand-full-rebuild`**, run by an
  operator on the host, under the memory cap, on demand (for example monthly). Never
  on the nightly cron, and never on any timer: it replaces every theme id, and the
  cascade takes the graph neighbourhoods and every Atlas layout and map with the old
  themes. Without the flag it refuses over existing themes; with it, run the steps in
  "A projection is a full rebuild" straight after.

Both edits are needed, or the old chain stays reachable:

1. Store a workflow whose steps are the real maintain chain, and
2. rewrite the `theme-maintenance` prompt to name that workflow explicitly rather than
   resolving it by semantic search.

Also reconsider `claude-haiku-5-5` for this task now that the chain includes judgement
about split candidates.

## Step 3 — confirm diverse recall lights up (DONE 2026-08-19)

After themes are populated, with no code change:

```
recall(query: "<something broad>", diverse: true, max_themes: 5)
```

should return claims spread across several semantically-named themes. Compare against
`diverse: false` — if the two are identical, the `!themes.is_empty()` guard is still
failing and the projection did not land.

Observed 2026-08-19: the same query flat search answers out of one theme came back under
`diverse=true` spread across "Evidence-Grounded Agent Memory Systems" (4,250 claims) and
"Graph integrity maintenance audits" (2,786) — both theme sizes confirmed against prod.
The result counts from that check were not re-verified when this file was written: the
deployed MCP `recall` schema does not expose `diverse`, so re-running it needs a token
and a direct `POST /api/v1/search/semantic?diverse=true`.

Note the failure mode this check has: before the size fix, `diverse=true` *also*
returned one theme, not
because the guard failed but because the whole subject sat inside a single 51,772-claim
bucket. A one-theme diverse result means either "no themes" or "themes too coarse" —
check the oversized query in the verify block before blaming the guard.

## HAZARD — `pgbackrest` must always run as `postgres`

Unrelated to theming, but it bit this run and belongs where an operator will see it.

**Every `pgbackrest` invocation goes through `docker exec -u postgres epigraph-postgres …`.**
Never as root.

```bash
# CORRECT
docker exec -u postgres epigraph-postgres pgbackrest --stanza=main --type=full backup

# WRONG — rewrites archive.info / backup.info as root:root
docker exec epigraph-postgres pgbackrest --stanza=main --type=full backup
```

On 2026-08-19 the second form was used. `pgbackrest` rewrote `archive.info` and
`backup.info` owned by `root:root`; the archiver process runs as `postgres`, so every
subsequent `archive-push` failed with `[103] Permission denied`. Measured fallout:
`pg_stat_archiver.failed_count` reached **1,791**, 711 WAL segments stranded, `pg_wal`
grew from 161 MB to 12 GB, and the follow-up backup died on a WAL-archive timeout.

Recovery, if it happens again:

```bash
docker exec epigraph-postgres chown -R postgres:postgres /var/lib/postgresql/data
docker exec -u postgres epigraph-postgres psql -c "CHECKPOINT;"
docker exec -u postgres epigraph-postgres pgbackrest --stanza=main --type=full backup
docker exec epigraph-postgres psql -U epigraph -d epigraph \
  -tAc "SELECT failed_count, last_failed_time, last_archived_time FROM pg_stat_archiver;"
```

The 2026-08-19 repair touched 25,710 files; the backlog then drained, a checkpoint
recycled `pg_wal` (257 MB at time of writing), and a correct full backup was taken as
`postgres`. `failed_count` is cumulative since `stats_reset` — judge health by
`last_failed_time` versus `last_archived_time`, not by the counter being non-zero.

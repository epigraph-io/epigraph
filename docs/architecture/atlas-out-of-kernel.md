# Moving Atlas out of the kernel (stage 2)

**Status:** Proposed (backlog 96a671a2; 2026-12-23). Nothing here is built.
The choices in section 2 are open; the rest of the document assumes the
recommended answers and says where another answer would change it. For C6 there is
no recommendation here.

Atlas draws maps of the claim graph: a shared public layout of themes, and
nested maps (one public, one per team) that open from themes to groups to
leaves of claims, agents and evidence. Its tables, routes and builders are
part of the kernel today. This document says what is left to move, how the
privacy rule survives the move, and in which order to do it.

Code is cited as `path::function`, as it stands in the tree this document was
added to.

## 1. Summary

- Atlas becomes a **stand-alone plugin**: its own process, its own Cargo
  workspace, its own tables and its own migration ledger. It links no kernel
  crate and reads claims, edges and evidence only through the kernel's REST or
  MCP API ([plugin-integration.md](plugin-integration.md); backlog f5b980b5,
  6c4a5a5b).
- **Stage 1 comes first.** This document assumes it is merged; it reaches `main`
  with staging batch B. After it, the engine no longer names Atlas types, and the
  counters that say "a reader lost a row" are a neutral kernel table,
  `readable_set_epochs` (migration 452). That table and its triggers stay in the
  kernel for good.
- **The privacy rule does not change:** a map stops being served as soon as a
  row it counted becomes unreadable to someone who could read it. The plugin
  keeps the rule by reading the counters through one new kernel SQL function,
  in the same database.
- **The largest gap is not the table move.** The builders read the whole of a
  team's data, embeddings included, over a database login that bypasses row
  security. A plugin may not do that, and today's REST API cannot replace it.
  Choices C3, C4 and C5 below come from this.
- The kernel's own Atlas tables are dropped **last**, after the Explorer has run
  against the plugin for a while. Until the kernel release that removes Atlas,
  going back is one configuration change **and a fresh build of the kernel's
  maps**; without that build the kernel withholds its outdated maps (section 8).

## 2. Choices the operator must make

Seven choices are open. Step 1 of the plan (section 10) can start before any is
answered. C4, C5 and C6 are needed before step 3, C1 before step 4, C3 before
step 6, C9 and C10 before the Explorer switches. The numbers are those of the first
draft; the missing ones are already ruled and listed below.

| # | Question | Recommendation |
|---|---|---|
| C1 | Where does the plugin's code live? | In this repository under `services/atlas`, as its own workspace |
| C3 | One read-only builder account for all teams, or one per team? | One per team |
| C4 | May raw embeddings leave the kernel over REST? | Yes, through one bulk route with a scope of its own |
| C5 | Which shape do the new kernel read routes get? | No new route for K1; one new route each for K2, K3, K4 and K5 |
| C6 | What happens to the per-reader placement of themes the layout does not know? | None here: the options meet an earlier ruling, see below |
| C9 | How long do both sides exist before the kernel tables are dropped? | At least 14 days with clean nightly runs |
| C10 | When is a nightly job installed? | The kernel's theme upkeep as soon as step 1 lands; the map job once, from the plugin |

**C1. Where the code lives.** The ruling asks for a workspace of its own and does
not say where.
(a) `services/atlas`, a separate workspace in this repository, as the Explorer
is: a change to a route, the plugin and the Explorer can be tested together in
one place. (b) A repository of its own: a stronger boundary, but the
cross-process privacy test then needs a pinned kernel, and every contract change
takes two pull requests. *Recommended: (a)*, with a CI check that refuses any
path or git dependency on a kernel crate, and with the plugin's own workflow
**not required** for kernel changes, so that no kernel change waits for the
plugin. Moving later from (a) to (b) is cheap. With (a), section 5 of
[plugin-integration.md](plugin-integration.md), which assumes that a plugin has its
own repository, needs a sentence for this case; step 4 adds it.

**C3. The builder's account.** A team's map is built by a service account,
registered as an OAuth client, that the team admits as a **reader** (the pattern
ruled for a pipeline agent in 5a84b09d). The team sees it in its member list, and
removing it stops the builds. So a team has a map only once it has admitted an
account. (a) One account for all teams: one client and one secret to look after,
but a stolen secret opens every team that admitted it, and only the scoping of each
read (K2) keeps two teams apart during a build. (b) One account per team, and one
without a team for the public map and the layout: a stolen secret opens one team,
and a build cannot read another team's rows even by mistake. The price is one
registration and one secret per team; and since all secrets lie on the plugin's
host, it does not help against someone who controls that host. *Recommended: (b)*,
because it adds a second barrier to the privacy rule. The scoping of K2 and its
tests are needed in both cases.

**C4. Embeddings over REST.**
The builders cluster on the 1536-number embedding vectors. The kernel stopped
returning those over REST on purpose, because text can be partly recovered from
a vector (`crates/epigraph-api/src/routes/crud.rs::get_theme_embeddings` now
returns two numbers per claim). (a) A bulk route that returns vectors for rows
the caller can read, behind a new scope that only the builder accounts hold,
with an audit event per export. (b) The kernel computes the theme clusters and
returns group ids: Atlas computation then stays in the kernel. (c) The plugin
embeds the claim text itself: this costs money, and its vectors drift from the
kernel's. *Recommended: (a).* The account can read the claim text anyway, so the
vectors tell it nothing new. This partly reverses an earlier tightening, so it
should be an explicit decision. The rule on theme averages (749aa96a: no centroid
for a reader who can read none or fewer than half of a theme's claims) is about a
different disclosure and stays as it is.

**C5. Shape of the new routes.** That some new reads are needed follows from the
REST-only rule. What is open is their shape; section 7 has the details.
- *K1:* (a) use `/groups/mine` as it is; a delegated run token then sees fewer team
  maps. (b) A new route that also covers those tokens. *Recommended: (a)*, and (b)
  when someone needs it.
- *K3:* (a) one new route with all themes the reader can read. (b) Read all pages of
  the existing overview, which then needs the creation time added; every
  layout request costs one call per 200 themes. *Recommended: (a).*
- *K2, K4, K5:* one route each, described without reference to Atlas and usable by any
  client. *Recommended: accept.* If one is refused, section 7 says what Atlas
  loses.

**C6. Per-reader placement.** The layout is computed from public rows, so it does not
know a theme without a public claim. Today the reader sees such a theme in the region
nearest to the average vector of the claims they can read, without exact
coordinates (`AtlasLayoutRepository::viewer_regions`). *The conflict:* the plugin does
not have that average, while an earlier ruling (4df9ec4b, confirmed by
f342e24c and f012b909) lets the shipped placement stand; only an exact per-reader
*position* waits for the per-viewer view. The options:
- (i) *Keep it with a neutral kernel route.* The caller sends a few points and theme
  ids, and the kernel answers, for each theme, which point is nearest to the
  average of the claims the caller can read. No vector leaves the kernel. It is one
  more route, and it has to respect the threshold of 749aa96a.
- (ii) *Keep it in the kernel until the per-viewer view exists.* Nothing changes for
  readers, but the kernel keeps the layout tables and some Atlas code, so steps 9
  and 10 cannot be finished.
- (iii) *Drop it.* Such themes are listed as "not placed". This is the least work and
  takes something away from readers. It needs a new ruling that replaces the
  earlier one.

This document does not choose. Sections 3 to 10 are written so that each option fits;
where one makes a difference, they say so.

**C9. Overlap.** *Recommended: at least 14 days* of the Explorer running on the
plugin, with a clean nightly run each night and no fall-back, before the kernel
tables are dropped. The drop is the only step that cannot be undone by going
back to the previous release and building the maps again.

**C10. Nightly job.** The kernel's `atlas_nightly` is not installed by anything in
the repository (backlog f6e4cf25, open). *Recommended: do not install it.* Step 1
splits off the part that maintains the kernel's own themes; an operator can install
that job once step 1 is merged. The map part is installed once, from the plugin.
Until then the maps are refreshed by hand.

### Already ruled

| What | Settled by |
|---|---|
| Atlas becomes a stand-alone plugin in two stages; its tables, routes and builders move, the shared layout among them | f5b980b5, option a |
| Same database as the kernel, own schema (C2). The plugin reads the counters through a function on its contract list, so map and counters are compared in one SQL statement, and a restore brings both back to the same moment | f5b980b5 |
| Kernel data only over REST or MCP, no kernel crate (6c4a5a5b). The bypass login of today's builders is therefore not available to the plugin | 6c4a5a5b |
| A build has no single database snapshot (C7). Section 6 keeps privacy exact without one. The price: a build can mix two moments, so a link count can be off by what was written meanwhile, and a build during many tenancy changes is thrown away more often | follows from 6c4a5a5b |
| The plugin may receive the reader's own token (C11), uses it for that request and never stores it. This holds for a plugin on the kernel's host under the same operator. If someone else runs it, a narrower kind of token must come first | 6c4a5a5b; [plugin-integration.md](plugin-integration.md), section 1 |
| The stored maps are built again, not copied (C8). They are derived data; the stored rows are counted once more before the switch | follows from f5b980b5 |
| Theme ids are valid for one theme run only. The plugin does not treat a stored theme id as lasting, and every map is built again after the themes are rebuilt | 07e0ec9a |
| Claim counts per theme are counted for the reader (K3) | 749aa96a |
| The kernel does not wait for a plugin. Phases E and F (section 9) are the **one exception**: the kernel's Atlas code and tables leave only after the plugin serves, because the ruled two stages require that order. No other kernel change waits | [plugin-integration.md](plugin-integration.md), section 1; exception: f5b980b5 |

Two details follow and are not choices. Links between two themes
(`GET /api/v1/graph/links`) are a plain kernel read and stay in the kernel; the route
takes sets of theme ids, and the plugin turns a region into its themes. And
`GET /api/v1/claims/:id/placement` loses its `layout` block, which reads the layout
tables; the Explorer asks the plugin for it. That removes a field from a published
response, so the release notes say so.

## 3. What is left in the kernel after stage 1

### 3.1 Tables

| Table | From | Holds | Leaves the kernel? |
|---|---|---|---|
| `atlas_layout_runs`, `_regions`, `_themes`, `_theme_links` | 197 | The shared layout. Computed from public rows only, no row security | Yes |
| `atlas_map_runs` | 210 | One row per build of a map, with the counters it was built at | Yes |
| `atlas_map_levels` | 210 | The nested level documents (JSON) | Yes |
| `readable_set_epochs` | 452 | Per group: rows that entered or left its readable set | **No**, kernel table |

Four foreign keys cross the boundary: `atlas_map_runs.owner_group_id` and
`atlas_map_levels.owner_group_id` to `groups`, and `atlas_map_levels.theme_id`
and `atlas_layout_themes.theme_id` to `claim_themes`. All four cascade. The
plugin cannot keep them, because kernel tables are not part of its contract.
Section 5 says what replaces them.

Migrations 197, 210 and 452 stay in the kernel's ledger as history. An applied
migration is never edited.

### 3.2 Routes

| Route | Handler | Kernel data it needs per reader |
|---|---|---|
| `/api/v1/atlas/maps` | `routes/atlas_maps.rs::atlas_maps` | the reader's groups and their names |
| `/api/v1/atlas/maps/:map/themes` | `::atlas_map_themes` | none beyond the groups today; claim counts per theme in the plugin (section 5) |
| `/api/v1/atlas/maps/:map/:hierarchy/levels/:id` | `::atlas_level` | which nodes of a leaf the reader can read, and the agents' names; edges co-owned by two teams, with their masses, frames and claim frames |
| `/api/v1/atlas/maps/:map/:hierarchy/claims/:claim_id/leaf` | `::atlas_claim_leaf` | whether the reader can read the claim, and its **current** theme (`AtlasServeRepository::leaves_of_claim`) |
| `/api/v1/graph/themes/layout` | `routes/graph_layout.rs::themes_layout` | all themes the reader can read, with claim count, current label and creation time (the `stale` flag is computed from it); the average vector of the reader's claims, for themes the layout lacks |
| `/api/v1/guest/graph/themes/layout` | `routes/guest.rs::themes_layout` | the same, for public rows |
| `/api/v1/graph/links` | `routes/graph_layout.rs::graph_links` | live edges and claims |
| `/api/v1/claims/:id/placement` (its `layout` block) | `routes/placement.rs::claim_placement` | the claim's theme |

There are no Atlas MCP tools. Four properties of these answers are part of the
move and need a test on the new side: they are `private, no-store` with
`Vary: Authorization`; every refusal of a map or level has the same body as an
unknown id; no body contains a counter or says that rows were withheld; and an
outdated layout answers 200 with the status `layout_invalidated`.

### 3.3 Builders

All run on the maintenance login, by hand or from a systemd timer that nothing
installs.

| Program (`crates/epigraph-cli`) | Does | Goes to |
|---|---|---|
| `atlas_layout` | the shared layout | plugin |
| `atlas_meaning`, `atlas_links` with `scripts/atlas_meaning_core.py`, `atlas_links_core.py` | first build of a map's two hierarchies | plugin |
| `scripts/atlas_offbox_compute.py` and `atlas_nightly/offbox.rs` | run heavy computation on another machine, for both parts of the nightly: `theme-cap` and `atlas-meaning` | **split**: the kernel keeps the `theme-cap` half under a neutral name, the plugin takes a copy with the `atlas-meaning` half |
| `atlas_naming` | names groups through the Claude CLI | plugin |
| `atlas_nightly`, map part | refreshes every map | plugin |
| `atlas_nightly`, theme part | assigns claims to themes, settles emptied themes, splits oversized ones, enqueues `ClusterGraph` | **stays in the kernel** |
| `atlas_undo` | removes a published run, with an audit row | plugin, with its own audit table |

The theme part changes `claim_themes`, which is kernel data that other readers
use. It is in `atlas_nightly` because the maps need fresh themes first:
`build.rs::run_night` settles, assigns and splits before it reads a map. That
order has to survive the split into two jobs (step 1). The plugin reads over REST when
the upkeep last finished (K2); it does not use the kernel's lock.

### 3.4 Crates and shared code

| Code | Today | After |
|---|---|---|
| `epigraph-atlas-contract` (document format, limits, checks) | crate, used by the API and CLI | moves unchanged |
| `epigraph-atlas` (`atlas_flow`: edge weights in a leaf) | uses `epigraph-engine` for the per-relationship transmission table and the hypothesis index, and `epigraph-db` for its rows | moves; the engine parts need a replacement (R6) |
| `epigraph-db`, `repos/atlas_{flow,layout,leaf,map,meaning,naming,serve}.rs` | SQL over Atlas and kernel tables | split: Atlas SQL moves, kernel reads become REST calls |
| `epigraph-core/src/projection.rs` | 2-D projection, also used by theme routes | stays; the plugin has its own copy |

By line count this is about 32,000 lines of source, scripts and tests inside source
files included, and about 20,000 lines of separate tests.

### 3.5 Kernel hooks that still name Atlas

Each must be gone, or be history, at the end:

- **Boot checks:** `crates/epigraph-api/src/state.rs` lists the two map tables
  among the tables that must have forced row security, and their triggers among
  those that must exist. The entries for databases older than 452 are history
  and leave with the others.
- **Kernel code that uses an Atlas module:**
  `epigraph-cli/src/bin/assign_unthemed_themes.rs` calls
  `AtlasMeaningRepository::unthemed_embedded_count`;
  `repos/maintenance_lock.rs` holds the Atlas lock keys.
- **Operator tools:** messages in `epigraph-cli/src/operator/` that say to
  re-run `atlas_layout`; the function table in `bin/tenancy_backfill.rs`. The
  operator tools also count the epochs their moves change. That is kernel
  behaviour and stays.
- **Scripts:** `theme_cap_split.py`, `theme_pipeline.py` and
  `project_to_themes.py` print Atlas rebuild steps or list Atlas tables.
- **Tests, CI and records:** the crate rule in `crate_layering_ratchet.rs` and
  its section in [crate-layering.md](crate-layering.md), the table lists in the
  tenancy test registers, `docs/tenancy/authority-snapshot.txt`, the undo
  scripts for 079, 210 and 452, and the Atlas jobs in `ci.yml`, `explorer.yml`
  and `test-shard.py`.
- **Units and end-to-end scripts:** `deploy/systemd/epigraph-atlas-nightly*`;
  `scripts/e2e/atlas-latency-browser.mjs`, `probe-atlas-latency.sh` and the
  README beside them.
- **Mentions, mostly in comments:** in `epigraph-db/src/`, `visibility.rs` and
  `repos/{privatization,cluster_run,evidence,agent_disclosure}.rs`;
  `epigraph-jobs/src/postgres_queue.rs`;
  `epigraph-api/src/routes/{claims_batch_get,projection}.rs`;
  `epigraph-cli/src/lib.rs` and `crates/epigraph-cli/README.md`;
  `scripts/theme_cap_core.py` and `scripts/requirements.in`; `docs/deploy.md`,
  `docs/tenancy.md` and `docs/ops/theme-v2-promotion-runbook.md`.

## 4. The plugin

```
 browser -> Explorer --(reader's token)--> kernel REST
                 \                             ^
                  \--(reader's token)--> Atlas plugin
                                          |  reads kernel data over REST:
                                          |   - serving: the reader's token
                                          |   - building: its own account
                                          v
                                   schema `atlas`   +  one kernel function
                                   (own tables)        (the counters)
```

- **Processes:** one server and one set of builder commands.
- **Database logins:** one that can only read the `atlas` schema, for serving,
  and one that can also write it, for building. Neither is a member of
  `epigraph_app` or `epigraph_maintenance`. So the database itself refuses a
  read of `claims`, and the rule does not depend on code review.
- **Schemas:** `atlas` for tables, `atlas_meta` for the migration ledger. The
  ledger must not share `public._sqlx_migrations`, because the kernel's migrator
  refuses versions it does not know. The migrator uses its own connection
  variable and never falls back to `DATABASE_URL`.
- **Who is asking:** the plugin forwards the caller's token to the kernel and
  uses the groups the kernel answers (section 7, K1). The kernel
  has then checked the signature, the expiry and the revocation list. The plugin
  needs no signing key and does not depend on the kernel's signing algorithm. A
  request with no such answer is refused.
- **Commands:** `migrate`, `verify` (contract check and ledger check, changes
  nothing), `serve`, and the builders. `serve` runs the contract check at boot
  and refuses to start when it fails.

EpiScience already uses the separate ledger and the boot check, and those are
worth copying. Its links to kernel crates are not.

## 5. The database contract

The plugin relies on this list and nothing else in the kernel's database. The
list has a version number, and a change to an entry needs a new version.

| Entry | Kind | Used for |
|---|---|---|
| `epigraph_readable_set_epochs(uuid[])` | function, **new** | comparing counters |
| `epigraph_session_groups()` | function, exists | the row policies of the `atlas` tables |
| `epigraph.group_ids` | session setting, exists | the groups of the reader, or of the map being built |
| the world group's id | constant, exists | the public map |
| `epigraph_plugin_contract` | role without login, **new** | holding EXECUTE on the functions above; a plugin's logins are made members |

**The new function**

```sql
epigraph_readable_set_epochs(p_groups uuid[])
  RETURNS TABLE (owner_group_id uuid, n bigint, left_n bigint, narrowed_n bigint)
```

- It reads only; it is `STABLE`, a SECURITY DEFINER with a pinned search path,
  and not executable by PUBLIC, like the kernel's other definers.
- It answers for the world group and for groups in the session's own set. For any
  other group it returns **no row**, so it does not reveal whether the group
  exists. Like every kernel policy, it trusts the group list the login has set, so
  the plugin's logins are trusted to set it only from the kernel's answer (K1); the
  nightly's clean-up is the one exception (below).
- It answers only for the kinds of group whose counters the kernel keeps: world,
  team and community (`epigraph_readable_set_bump` in migration 452). For any
  other kind it returns **no row**. The plugin also refuses to build a map for
  such a group, as `AtlasMapRepository::write_run` does.
- For a team or community that exists and was never changed it returns zeros.
  For a group that does **not exist**, or whose status is `deprovisioned`, it
  returns no row. The foreign key that deletes a group's maps with the group does
  not move to the plugin, so the function has to make this difference.
- For the world group, a missing row or a NULL stays missing or NULL.

*The reader's rule is one line: no row, or a NULL, means withhold.*

**Groups that end.** `DELETE FROM groups` is the rare case: the kernel refuses it
unless forced (`epigraph_block_group_delete`, migration 060). A group normally
ends with the status `deprovisioned`, and its row stays.

| Status | The function | The maps |
|---|---|---|
| `active` | answers | built and served |
| `suspended` | answers | built and served as before: the status does not change who reads the group's rows, and the counters still guard the maps |
| `deprovisioned`, or deleted | no row | withheld at once, no new build, removed by the next nightly run |

Remaining members of a deprovisioned group can still read its rows one by one
(`epigraph_live_memberships` does not look at the status). Only the maps end. This
is new: today the status plays no part in serving a map.

The function is not offered over REST. The counters would tell a caller how often
a group's data changes.

**What replaces the four foreign keys**

| Today | In the plugin |
|---|---|
| Deleting a group deletes its maps | The function returns no row for the group, so its maps are withheld at once and the nightly deletes them (clean-up, below). The same holds for a deprovisioned group |
| Deleting a theme deletes its levels and its place in the layout | The theme list and the layout keep only themes in which the reader can read a claim (K3), so a deleted theme disappears from them. A level opened by its id stays until the next build. That is outdated, not a leak: hiding a theme's claims raises the counters. A rebuild of the kernel's themes gives new ids (07e0ec9a), so the nightly checks whether the stored theme ids still exist and, after a rebuild, builds the layout and every map again |

**The nightly's clean-up.** "No row" has several causes, so the clean-up asks a
precise question. It takes the groups from the team maps it has **stored**, not
from K1, puts each one in the session's set and calls the function. Only a
successful call that returns no row for that group deletes the group's maps. A
failed call deletes nothing. A team that has removed the builder's account still
gets a row: its map stays, guarded by the counters, and is no longer refreshed. The
public map is never cleaned up this way; a missing world row is a fault, which
withholds every map and is reported.

**Row security in the plugin.** The run and level tables keep forced row
security: a reader's session sees public maps and its own groups' maps. The kernel's
policies also let maintenance logins and kernel definers read everything; the
plugin's policies leave those two arms out and name the builder login instead.
The guards that keep a row's owner and visibility from changing are copied as the
plugin's own functions. The layout tables hold public totals only and stay
without row security, as now.

## 6. The privacy rule across two processes

**The rule.** A stored map contains totals, names and links computed from rows.
When a reader loses access to one of those rows, or to its text, every map that
counted it must stop being served, for every reader and on every route, from the
moment the change commits. Filtering single claims out of a leaf is not enough,
because the totals above it still include them.

**How it works today.** A change of tenancy raises a counter in the same
transaction, by the triggers of migration 452. A build stores the counters it saw.
Serving compares, in the same statement that reads the map
(`AtlasMapRepository::level_for_viewer`, `AtlasServeRepository::served_runs`,
`AtlasLayoutRepository::run`):

| Stored on the run | Must equal | Applies to |
|---|---|---|
| `map_left_epoch` | the map's own group, `left_n` | team maps and the public map |
| `public_left_epoch` | the world group, `left_n` | every map, because a team's map also draws public rows |
| `visibility_epoch` | the world group, `narrowed_n` | the layout |

Rows that *arrive* do not withhold a map; it is only incomplete until the next
build. Counters `n` say that a rebuild is due and never affect serving.

**Building in the plugin.** The order is what matters:

1. Read the counters for the map's group and the world group, **before the first
   REST read**. These values go on the run. Missing row: stop.
2. Read the data over REST. Every read names the map's readable set (K2), not
   "whatever the builder's account can read".
3. Compute, and write the run as unfinished.
4. Take the map's publish lock and read the counters again. If a compared counter
   (`left_n`, or `narrowed_n` for the layout) moved, discard the run. If not, mark
   it finished **with the values of step 1**.

This is exact without a shared snapshot. Take any claim, edge or evidence row that
leaves the map's readable set, or any claim whose text is sealed, and call the
commit of that change *c*:

- *c* before step 1: every later read is newer than *c*, so the build never sees
  the row in the set.
- *c* after step 1: the counter rises in the same commit, so it no longer equals
  the stored value, and the run is withheld, whether *c* fell between two pages
  of the build or a month later.

Four conditions carry this argument, and each gets a test:

- *The stored values are those of step 1.* Storing the values of step 4 would hide
  a change made during the build. Step 4 only saves work.
- *The reads are scoped to the map.* An account may be in several teams (C3). A
  row moved from team A to team B stays readable to the account, so an unscoped
  read would keep it in A's map. The scope covers names as well as rows. A map
  stores the ids of agents, not their names; the stored label is a fixed
  placeholder, because the document format does not allow an empty one. The name is
  looked up for each reader when a leaf is served (K4), and cut to the format's label
  length. Where an export does return names, they are those the
  *requested set's* audience may see, never those the builder's account may see (K2).
- *Nothing is taken from an earlier run unless this build confirms it.* A nightly
  build may reuse parts of the previous run.
  The argument above speaks only of what this build reads, so a reused node, edge
  or label is allowed only if a read made after step 1 returned the same node, the
  same edge and the **same text**. Otherwise the part is built again or left out.
  A group name is reused only under an equal naming key, which covers the whole
  input it was made from (`atlas_naming/prompt.rs::naming_key`).
- *The kernel's bulk reads are fresh*: from the primary database, never from a
  cache or a delayed replica.

**Serving in the plugin.**

1. Get the reader's groups from the kernel, with the reader's token (K1). A guest
   has none.
2. In one SQL statement on a session stamped with those groups, read the latest
   finished run, the document and the counters. Withhold unless the comparisons
   above hold.
3. For a leaf, ask the kernel which of its nodes this reader can read, and under
   which name agents are shown to this reader (K4). Fill in the names and drop the
   nodes the reader cannot read, as `LevelDocument::for_viewer` does today. "Can
   read" means the text, not only the row: a sealed claim is not readable to a
   reader who would get no plain text for it. For a leaf of a team's map, ask for the
   co-owned edges as well (K5).
4. Compare the counters once more, directly before answering. Step 3 is a network
   call, so more time passes than today.

Step 4 checks the counters, not the membership. A reader who is removed from a team
between step 1 and the answer can still get that one answer. The kernel has the
same window within one request; here it is longer by the calls of step 3. The
plugin keeps it short by asking for the groups in every request and by never
caching them.

Only the co-owned overlay (K5) may fail without a refusal: the leaf is then served
without those edges, as today. Any other error, a timeout, a kernel that does not
answer, or a function that is missing leads to a refusal, never to an unchecked
map. Neither the counters nor the result of a comparison is cached. The Explorer
may keep answering 304 for an unchanged document only after the plugin has answered
200 for this request, as now.

**What the counters must cover.** The kernel cannot clean up the plugin's tables, so
everything that must withhold a map has to go through a counter.

| Change | What must hold |
|---|---|
| A claim, edge or evidence row leaves a readable set | `left_n` of that set rises in the same transaction, and `narrowed_n` as well when the row was public |
| The text of a claim is **sealed** | the same: `left_n` of the claim's set rises in the sealing transaction, because a map can hold the text and names made from it. This is part of the contract and has a test in step 2; it holds for any reader of the counters |
| A row's text is replaced without a seal | not a change of readers. The next build takes the new text; an operator who removes text on purpose builds the maps afterwards |
| A row is **deleted** | not a change of readers. A map may count the row until the next build, and the next build leaves it out |
| Only a belief mass, a frame or a claim's frame changes | no counter. These give the weight of a line inside a leaf, never text; the next build takes the change up |
| An agent's displayed name | not a row of the set. A map holds the agent's id only; the name is looked up when a leaf is served (K4) |

## 7. Reads the kernel's REST API cannot do yet

| # | Read | Why today's routes do not cover it | Without it |
|---|---|---|---|
| K1 | **Who am I:** the groups the token can read, and their names | Mostly covered. For a signed-in person or a service client, `/groups/mine` (scope `groups:read`) returns the set the kernel itself reads with: both use `epigraph_live_memberships`. `/agents/me` gives the principal. The bearer check refuses operated agents, except with a delegated run token (`middleware/bearer.rs::extract_viewer`); only for those is there no single answer | a delegated run token gets fewer team maps, never more |
| K2 | **Bulk export of one readable set** (`public`, or one group's rows): claims with text, theme and embedding; edges; evidence; agents; masses, frames and claim frames, each filtered by its own audience; theme labels. Paged by a stable cursor. The id of the latest cluster run is wanted too, for information only, and the time and result of the kernel's last theme upkeep, for the order of the nightly jobs (step 1) | `/graph/edges` returns at most 5,000 edges and has no cursor; `/evidence` pages by offset; `/claims/batch-get` needs the ids first; no route returns vectors or takes a set | no team or public map can be built by a plugin |
| K3 | **All themes this reader can read**, with claim count, label and creation time; ids are an optional filter. It starts from the kernel's themes, not from the plugin's list, because a theme the layout does not know must appear as well | `/graph/themes/overview` has id, label and count, in pages of at most 200, but no creation time | the layout route reads all pages of the overview for each request, and cannot compute `stale` |
| K4 | **Which of these ids can I read**, for up to 100 mixed claims, agents and evidence; with an agent's name and a claim's current theme | `/claims/batch-get` takes claims only and returns whole claims | agents' names cannot be shown, except with one call per agent (`/agents/:id`), and evidence is read one id at a time; so K4 is needed for every leaf |
| K5 | **Edges among these ids, with masses, frames and claim frames**, including edges co-owned by two teams. The caller names a readable set; the belief rows must be visible to that set **and** to the caller | no route takes a list of ids | leaves lose the co-owned edges, which are an optional overlay today |

Rules for these routes:

- Each is read with the caller's own row security. None gives a caller more than
  the caller can already read one row at a time, except the embedding vectors
  (C4).
- K2 returns, for a group, exactly the rows that group owns with no co-owner. The
  kernel applies this, so that each plugin does not have to invent it. Any client
  that publishes something *for one group* needs the same rule, for example an
  export or a report. The build also needs the public set and reads it with a
  second call. The two calls are two moments: a row that becomes public between them
  can come twice or not at all. That is not a leak. The builder removes
  duplicates by id, and the next build has the missing row.
- K1 gives the principal's own groups, never a set widened by an elevated session.
- K5 is useful to any client that draws a small graph of known claims.
- K2 decides agent names for the **requested set's** audience, as
  `agent_disclosure.rs::names_for_audience` does, and never for the caller. A
  sealed claim, and evidence sealed with it, is exported without text and marked as
  sealed.
- K4 answers for the caller: whether the *text* of a claim or evidence row is
  readable, and an agent's name as this caller may see it now.
- Names, documentation and tests do not mention Atlas.
- Guests need K3 for public rows. The guest overview route
  (`/api/v1/guest/graph/themes/overview`) has those counts, page by page.
- The per-reader placement (`AtlasLayoutRepository::viewer_regions`) has no row in the
  table. If C6 is answered with option (i), it becomes K6.

## 8. The Explorer

The Explorer already links no kernel crate and keeps its own copy of the document
schemas under `services/explorer/contract/`. The switch is therefore small:

- One new optional setting, `EPIGRAPH_ATLAS_URL`. Unset means the kernel's
  address, so the release that adds it changes nothing.
- With it set, the four map calls (`src/upstream/atlas_maps.rs`) and the layout
  call (`src/upstream/atlas.rs`) go to the plugin. All other calls stay with the
  kernel, among them batch-get, claim context and theme-to-theme links.
- A claim's place in the layout comes from the plugin instead of from
  `placement`. The page already works when that block is missing.
- The plugin keeps the kernel's paths and bodies, so the same fixtures test both.
- The Explorer passes the reader's token on (section 2, already ruled). The plugin
  neither stores nor logs it.

If the plugin is down, the Atlas pages say so and the rest of the Explorer works.
The Explorer does **not** fall back to the kernel by itself: two sources that
silently replace each other would hide a fault.

**Switch:** build all maps in the plugin; compare both sides with the parity test
(step 8 of the plan); set the variable; restart the Explorer.
**Back:** run the kernel's builders for the layout and every map, unset the
variable, restart. The build is needed because the kernel's maps are still
guarded: every map, team maps included, compares the *world* group's `left_n`, and
the layout its `narrowed_n`. One public row that left the public set since the
last kernel build therefore withholds all of them. Themes retired
in the meantime also take their stored levels along, through the kernel's foreign
keys. Without the build, going back is safe but shows no maps. The build time is
measured before the switch (section 9.3), and the kernel's builders stay
runnable until step 9.

## 9. Order of the move, undo, and risks

### 9.1 Order and undo

| Phase | State | To undo it |
|---|---|---|
| A | The kernel has the new function and routes; nobody uses them | Undo script drops the function and takes the memberships out of the new role (see the rule on the role below); revert the routes (no client uses them yet) |
| B | The `atlas` schema exists and is empty | Drop schemas `atlas` and `atlas_meta`. No kernel object changes |
| C | The plugin builds its maps; the kernel still serves | Stop the plugin's jobs |
| D | The Explorer reads from the plugin | Build the kernel's maps again, then unset `EPIGRAPH_ATLAS_URL` |
| E | A kernel release without Atlas routes and builders; its tables are still there | Install the previous kernel release, build the kernel's maps again, unset the variable |
| F | A kernel migration drops the six Atlas tables | Undo script creates the tables **empty**, with their policies and triggers; then the previous release; then rebuild |

Rules that hold in every phase:

- **Every mismatch refuses.** A plugin on a kernel without the function does not
  start. A kernel without Atlas routes answers 404 to an Explorer that was not
  switched. An older kernel on a database after phase F still starts; its Atlas
  routes get an error for a missing table and serve nothing, and the rest of it
  works. Empty tables after an undo mean "no map yet".
- **An undo leaves the migration ledger as it is.** A kernel that migrates on boot
  refuses a database with migrations it does not know (`DbAheadOfBinary`). To
  start an older release, turn migrate-on-boot off or set
  `EPIGRAPH_MIGRATE_ALLOW_DB_AHEAD=1`, as the header of
  [452-undo.sql](../runbooks/452-undo.sql) says. This applies to the undo of A and
  F, and to E as soon as any other migration was installed since.
- **The new role belongs to the whole database cluster.** The undo of A first
  removes the plugin's logins from the role and then drops the function. It drops
  the role only when no other database of the cluster uses it. A plugin that
  is still running then refuses to serve.
- **E and F wait for the plugin; nothing else does.** This is the exception ruled in
  f5b980b5 (section 2). A kernel change that is not one of these two is never held
  back for the plugin. With option (ii) of C6, the layout's tables, route and
  builder stay out of phases E and F until the per-viewer view exists.
- **Release before drop.** Phase F runs only when no installed program names the
  tables. The drop checks for unexpected dependent objects and does not use
  CASCADE beyond the six tables.
- **The counters are never reset.** No step writes to `readable_set_epochs`. The
  undo script of 452 changes: once the plugin exists, 452 can only be undone after
  phase A is undone.
- **Two builders never write one map.** The two sides have separate tables, so
  during phase C both may build. Only one side is served.

### 9.2 Risks

| # | Risk | What limits it |
|---|---|---|
| R1 | A map is served after a reader lost a row | Section 6; the cross-process test of step 7 with its negative cases |
| R2 | A build reads more than its map may show | The kernel applies the set (K2); a test with an account in two teams |
| R3 | After a restore, a counter is behind the maps, and an outdated map matches again | One database, restored as a whole. After any partial restore, delete all runs and rebuild; the plugin's runbook says so |
| R4 | Private text is copied: level documents contain claim labels and group names | True today as well. The tables stay in the same database and backups, under forced row security. The nightly also deletes runs that can no longer be served |
| R5 | Pages get slower: up to three HTTP calls for each leaf (K1, K4, K5) | Not measured. The existing latency tests (`crates/epigraph-api/tests/atlas_latency_gate.rs`, `services/explorer/tests/atlas_latency.rs`) are run against the plugin before the switch, with unchanged limits |
| R6 | The plugin's copy of the relationship weights drifts from the engine's | A file of test vectors, exported from the engine and checked on both sides; a difference is reported, and no kernel change waits for it |
| R7 | A build over REST takes too long or loads the kernel | Pages with a size limit; the kernel's rate limit applies to the account. A full trial build on realistic data is a condition of phase C |
| R8 | Many tenancy changes at night, so no build finishes | The build retries once, then keeps the old run, which is withheld if outdated. The nightly reports it and alerts |
| R9 | A secret of the builder is stolen | The client secret matters more than a token, because it gets new ones. Either reads all public rows and the text, and with C4 the vectors, of every team that admitted the account; one account per team (C3) limits that to one team. The scopes are read-only: `claims:read`, `groups:read` and the new embedding scope. Removing the membership works at once. Suspending the client stops new tokens; a token already issued lives up to one hour, so it is revoked as well. Exports are audited |
| R10 | Theme upkeep stops when `atlas_nightly` goes | Step 1 makes it a kernel job of its own before anything is removed |
| R11 | A database login of the plugin is stolen | Both logins can set `epigraph.group_ids`, so each can read the stored maps and the counters of **every** team, but no claims. They are trusted like the kernel's own application login: kept on the plugin's host and used by nothing else |

### 9.3 To be measured before the move

None of this was measured for this document: the number of runs and levels stored,
per map; the size of the largest team's export; the time of a full build over REST;
the time of a full build by the kernel's own builders, which is the time going back
takes; the time of a leaf request with the added calls; how often `left_n` changes
in one night.

## 10. Plan, one pull request per step

Each step leaves the system working. Steps 1 to 3 are kernel improvements in their
own right and do not depend on the plugin being finished.

| # | Pull request | Tests that must pass |
|---|---|---|
| 0 | This document | link check |
| 1 | **Kernel: theme upkeep leaves `atlas_nightly`.** A job of its own (details below); `unthemed_embedded_count` and `themes_over_member_cap` move to `ClaimThemeRepository` | the existing nightly theme tests against the new job; `atlas_nightly` no longer writes `claim_themes`; both jobs respect one lock; a map build that starts before the night's theme upkeep has finished waits or stops, unless started by hand with the option to skip the check; a failed split is stored as finished with that result; emptied themes are still settled after a seal |
| 2 | **Kernel: contract function and role** (one migration, undo script, authority snapshot, contract page) | own group, foreign group, deleted and deprovisioned group, a group of a kind without counters (no row), never-changed group, NULL counter; sealing a claim raises `left_n` of its set in the same transaction; PUBLIC cannot execute; undo restores the catalogue |
| 3 | **Kernel: read routes K2 to K5** (K1 exists; K6 if C6 asks for it), one pull request each, and theme sets on `/graph/links` | a non-member gets nothing; a two-team member gets one set only; co-owned rows are not in a group's set; a two-team member gets names as the requested set may see them; a sealed claim and its evidence come without text; belief rows outside the requested set are left out; K3 lists a theme that the caller did not name; a cursor walk returns each row once; vectors need the new scope; a revoked token is refused |
| 4 | **Plugin: workspace, ledger, contract check, `migrate`, `verify`** | no kernel crate in the dependency tree; plugin-integration.md covers a plugin in this repository (C1); no start when an entry of the contract is missing; the kernel's migrator still runs on the shared database |
| 5 | **Plugin: tables and undo script** | row security with two teams; the serving login cannot read `claims`; up, down and up again gives the same catalogue |
| 6 | **Plugin: contract crate, computation and builders on REST** | the existing builder tests, moved; the same input gives the same document as the kernel's builder, except that agents carry the placeholder label; the four conditions of section 6, each with a version that breaks it (for the fourth: a carried theme with a row that left, and one with a changed label); no map for a group of a kind without counters; the clean-up deletes the maps of an ended group, and nothing after a failed call or when a team removed the builder's account |
| 7 | **Plugin: routes, and the cross-process privacy test** (below) | the existing route tests, moved; the four properties of section 3.2; a leaf is served without the overlay when K5 fails and refused when K4 fails; latency limits |
| 8 | **Explorer: `EPIGRAPH_ATLAS_URL`** | unset means no change; set, every Atlas page works with a plugin; plugin down gives a clear message; parity of both sources on one data set, the per-reader placement included unless C6 drops it |
| | *Switch (phase D), then the overlap of C9* | |
| 9 | **Kernel: remove routes, builders, crates, hooks** (sections 3.2 to 3.5), and the `layout` block | a search for `atlas` in `crates/` finds only migration history; `readable_set_epochs` tests unchanged |
| 10 | **Kernel: drop the six tables** (one migration, undo script) | upgrade from a filled database; undo gives empty, protected tables; the counters are untouched |

**Step 1 in detail.**

- *Order, not only a lock.* One lock keeps the two jobs apart but does not say which
  goes first. The map build checks that this night's theme upkeep is complete.
  Otherwise a theme that was just split keeps its old grouping for a night. Step 1
  therefore stores when the upkeep last finished and with what result. A failed split
  counts as finished and is reported, as today. A build started by hand can skip the
  check with an explicit option.
- *One path for assignment.* `bin/assign_unthemed_themes.rs` already assigns claims
  to themes, without a lock. The job takes over its code and the lock, and the
  separate program is retired or becomes a call of the job.
- *Settling comes along.* Sealing leaves emptied themes to the nightly
  (`ClaimThemeRepository::settle_seal_emptied_themes`). The new job must do this
  before `atlas_nightly` goes.
- *The off-box helper is split* as section 3.3 says.
- *Installing a timer is not part of the step.* It is an operator action (C10,
  backlog f6e4cf25).

Step 3 can run in parallel with steps 4 and 5. Steps 9 and 10 are separate, so that
a problem after step 9 is solved by installing the previous release. Step 10 also
updates the test registers and the 079, 210 and 452 undo scripts.

**The cross-process privacy test** (step 7) starts a real kernel, a real plugin and
one PostgreSQL. It carries over the cases of
`crates/epigraph-api/tests/atlas_maps_route_test.rs`:

1. Build every map and the layout. All are served.
2. For each of six changes (a claim, an edge, an evidence row; public, and owned by
   a team), made **through the kernel**: exactly the maps that counted the row are
   refused on every route, and the others are still served. The expected table is
   the one in `a_change_of_readers_withholds_every_aggregate_that_counted_the_row`.
3. The same changes with each counter trigger switched off: the map *is* served.
   This shows that step 2 tests the counter and nothing else.
4. A change made between two pages of a running build: the finished run is not
   served.
5. An account in two teams builds the first team's map. A row moved to the second
   team is not in the next map, and a name that only the second team may see is
   not in it either.
6. A claim of a counted team is sealed: its map is refused on every route, and the
   next build holds neither the text nor a name made from it, also when the
   theme is carried over from the run before.
7. A deleted group, a deprovisioned group, a missing world row, a NULL counter, a
   revoked EXECUTE permission and a stopped kernel: refused each time, with the
   usual body.

**The item is finished** when step 10 is installed: the kernel has no Atlas crate,
route, table or builder, the Explorer's Atlas pages run on the plugin, and this test
passes.

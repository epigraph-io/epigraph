# Share with team: moving private work into a team, and later to public

Status: design only, nothing is built. Operator request 2026-11-12: "We're going to need a
'publicise to team' function for workflows, subgraphs, and any private table." Measured against
`main` at `55b524f37`. Code is cited as `path::function` plus a fragment you can grep for, never by
line number.

> **Since migration 354 (2026-11-27, backlog c7752f07, a6e3dba2) the five harvester tables are
> dropped**, and share and publicize no longer carry fragments or sources (242's fragment hold and
> 215's source rule are gone, with their audit counts). Every harvester row, rule and question
> below describes the design as measured before 354.

Related documents: [claim-visibility-controls.md](claim-visibility-controls.md) (migration 206,
PR #784, decisions D-V1..D-V5), [papers-tenancy-followup.md](papers-tenancy-followup.md), and
`docs/deploy.md` (operator CLI runbook).

## 0. Summary

* **Why this is needed.** A ruling on 2026-11-12 says an epiclaw agent's writes default to its
  operator's **private** personal group. The operator then picks which work moves into a team
  group, and later which team work becomes public.
* **What exists today.** Migration 206 does this for **claims only**, one call at a time:
  * `epigraph_share_claims_with_team`: private → team;
  * `epigraph_publicize_claims`: group → public.

  Neither has a dry run, an undo, a team → team move, or any unit larger than a list of claim
  ids. The operator CLI (`reown-*`, `restrict-claims`, `regroup-claims`, `reown-workflows`,
  `reown-reverse`) covers more ground, but only on a maintenance connection.
* **What this spec proposes.**
  * **One act, four units of sharing:** a claim set, a workflow lineage, a subgraph selection,
    and a root row of any registered table.
  * **Three transitions:** private → team, team → team, and group → public.
  * **Preview, then apply.** A frozen selection, a plan digest, and a database-held manifest that
    makes every act reversible by compare-and-swap.
* **The rules that do the safety work:**
  * The database already makes every claim-derived row follow its claim (070 arm (d)).
  * An edge whose other endpoint stays private becomes **co-owned**, so the team cannot read it.
  * Pinned evidence, writer-owned rows and outsiders' challenges **never** move with the claim.
  * Sealed rows are refused.
  * Anything that removes a current reader is a **narrowing**, and is maintenance-only (R2),
    except a person narrowing their own claims when no reader loses them, or taking back
    their own publicize or share inside the undo window (migrations 396 and 455, section 4.5).
* **Operator rulings 2026-11-12** (section 0.1, R1–R8) settle eight questions:
  * a human is required for every act;
  * team → team is allowed, but any narrowing is maintenance-only;
  * a share or a publicize can be undone in the app for a configurable window (default 48 h);
  * that app undo refuses once anyone outside the original audience has built on the item;
  * the maintenance undo keeps attached rows in the team;
  * boundary edges are included at their most private meet.
* **Operator rulings 2026-11-30** (section 0.1, R9–R10) settle two more, on this spec's own
  recommendations:
  * a claim-set share includes the lineage hull by default;
  * a workflow share takes every generation of the name.
* **Phases:** seven implementable PRs (section 7.1). **Open
  questions:** numbered in section 8. Each one still open is ruled with the phase that needs it.

### 0.1 Operator rulings (2026-11-12, 2026-11-30, 2026-12-09 and 2026-12-22)

R1–R8 were ruled on 2026-11-12; the operator's words are quoted. R9 and R10 were ruled on
2026-11-30 (backlog d622d4af), which adopted this spec's recommended answer for each. R11 and R12
were ruled on 2026-12-22. The ruling of 2026-12-09, on sharing a live view, amends R1 and R2 and
says how R8 is honoured there; it stands after R12. Each ruling is followed by how this spec applies it, and the sections that implement it.

* **R1 (question 1): "Yes, requires me."**
  * Every share, move and publicize needs the **human**. The session principal must satisfy
    `epigraph_is_human_operator` (122): a live registry row and its recorded human OAuth client
    still active. `regroup-claims` already applies this test.
  * An **operated agent** (an epiclaw or stdio agent with an operator link) may not share,
    move or publicize on its own authority, whatever memberships it holds or inherits. Neither
    D-V3's `via = 'operator'` arm nor 206's author arm counts.
  * A human's delegated run token does not count as the human either. A delegated session is
    refused, as `server.rs::enforce_federated_scope` already refuses one.
  * The deployed 206 acts let an operated agent do this today, so the gate goes into **P1**.
  * Sections 4.2 and 7.1.
* **R2 (question 2): "team-to-team sharing is allowable, reducing visibility is maintenance
  only."**
  * Team A → team B is app-callable, by a human who is a live admin of A **and** writes B.
  * Any **narrowing** is maintenance-only. That covers public → team, team → private, and any
    act that removes a current reader.
  * **How this spec reads it.** A move in which some reader of A cannot read B (`readers_losing
    > 0`) removes an audience. The app therefore refuses it with `SHR11 narrowing:
    maintenance only` and points to `regroup-claims`. The app performs a move only when
    `readers_losing = 0`. R6 confirms this reading.
  * Sections 4.1, 4.2 and 4.5.
* **R3 (question 3): "Undoing publicise is viable for, say, 48 hours (configurable), then
  maintenance only."**
  * An app-level undo of a publicize is allowed inside a window that defaults to **48 hours**.
    The window is measured from the act's audit row (`share.publicized`, or 206's
    `claim.publicized`).
  * The window is held in a maintenance-written settings row (`share_settings.undo_window`), in
    the shape of 207's `bug_report_intake_settings`. Nothing is hard-coded.
  * Who may run it: the authority that may do the act. For a publicize that is a human live
    admin of the owning group (D-V2 plus R1).
  * After the window, the undo is maintenance-only (`reown-reverse`).
  * R7 extends the window to shares. R8 limits what the app undo may do inside it.
  * Sections 4.8 and 7.1 (P2).
* **R4 (question 4): "Kept in the team."**
  * When a share or move is undone **on the maintenance path** (`reown-reverse`), any claim
    that teammates attached rows to after the share **stays in the team**, together with those
    rows. Attached rows are evidence, BBAs, traces and edges.
  * That undo reverts only the claims nobody attached anything to, and reports the ones it kept
    as `kept_attached`.
  * The **app** undo inside the window does not keep anything. Under R8 it refuses outright.
  * Section 4.8.
* **R5 (question 6): "include it in the most private permission set."**
  * A boundary edge whose other end stays private is **included** in the plan. It is recorded
    in the plan's items and manifest, and set to the **most restrictive meet** of its endpoints:
    `('group', owner)` with a co-owner when the endpoints are in two groups.
  * That meet is readable only by principals who can read **both** ends. It is never widened,
    and the endpoint itself is not pulled in.
  * This is the 072 intersection, which arm (d) already computes. The act also applies it to
    evidence-endpoint edges, which arm (d) misses.
  * Section 3.3.
* **R6 (question 17): "Yeah, refuse."**
  * Confirms R2's reading. A team → team move that any reader of the source cannot follow into
    the target is a narrowing. The app refuses it (`SHR11`), and it is maintenance-only
    (`regroup-claims`).
  * Sections 4.5 and 7.2.
* **R7 (question 18): "yes."**
  * The configurable undo window (default 48 h) also covers undoing a **share**, and so a
    team → team move, which is a share between teams. It is measured from that act's audit
    row.
  * Who may run it: the authority that may do the act. That is the human who is a live admin of
    the group the rows came **from**: the home group for a share, team A for a move.
  * After the window, the undo is maintenance-only, with R4's rule.
  * Sections 4.8 and 7.1 (P2).
* **R8 (question 19): "Undo probably refuses at that point. Once the conversation starts, your
  public contribution to the conversation is irrevocable."**
  * **The principle: once others have built on a public contribution, it is irrevocable from
    the app; only maintenance can reverse it.**
  * This spec applies it to both kinds of act. Inside the window, the app undo of a publicize
    or a share **refuses the whole act**, all or nothing, if any principal outside the act's
    **original audience** has attached a row to any item since the act. The refusal is
    `SHR13 built on: maintenance only`.
  * The original audience is the readers of the owning group before the act: the home group
    for a share, team A for a move, the owning group for a publicize.
  * The refusal names the blocking rows: table, id, writer and `created_at`. Each of these rows
    is readable by the caller, because it hangs off an item the caller's group owns, or is
    public.
  * Section 4.8.
* **R9 (question 5), 2026-11-30: the lineage hull is included by default.**
  * A claim-set share includes the lineage hull: the `supersedes` chain and the
    `step_lineage_id` siblings of every named claim. This is the safe choice: a shared
    successor whose predecessor stays private hands every reader a `supersedes` UUID that
    resolves to nothing, an existence oracle on the private corpus.
  * The caller may still opt out (the `hull?` argument of `share_preview`, 5.1). Hull
    members that are not in the source group, or are sealed, are held (3.1).
  * Sections 3.1, 5.1 and 7.1 (P1).
* **R10 (question 7), 2026-11-30: a workflow share takes every generation.**
  * A workflow share always moves every generation of its `canonical_name`. A head-only share
    is not offered: after one, 202's hidden-row check would refuse teammates' `add_step`,
    `delete_step` and `ingest_workflow` on the name, and `find_workflow` would resolve a stale
    head for them.
  * A generation ingested into the source group after the share is brought in by the catch-up
    (3.2), not by a second partial share.
  * Sections 3.2 and 7.1 (P3).
* **R11 (question 20), 2026-12-22: the sharer's own agents are part of the sharer.** An agent the
  sharer operates that loses read of a shared claim does not make the share a narrowing.
  Section 4.5.
* **R12, 2026-12-22: "Allow undo of your own act."**
  * Whoever shared or publicized a claim someone else wrote may take that act back inside the
    window of R3 and R7. This is an exception to ruling ee0b52d1 (2026-12-04), which kept the
    app's narrowing to a person's own claims.
  * It restores only the audience the claim had before that act, and R8 still refuses it once
    others have built on the claim.
  * For claims the person who acted holds the undo, not the authority that could have acted: R3
    and R7's "who may run it" describe the plan acts of 4.8.
  * Section 4.5.
* **2026-12-09: sharing a live view. Decided, not built.** A *share* here is a view that another
  group reads through and that keeps following its source. It is not the act of sections 3 to 5,
  which changes who owns a row. Nothing in this repository implements it yet, and R1, R2 and R8
  stand unchanged for the acts that exist.
  * **Amends R1, for requests.** When a team engages to do requested work, the scope of what the
    requester may read is created as the engagement is committed, by a **human** live admin of the
    engaging team. That one act is standing authority: rows later written under the engagement
    join the scope as a live stream, with no human act for each. It covers engagements taken up
    from an open request as well as from an addressed one.
  * **Extends the delivery of request results in the same way.** The standing delivery that a
    human of the addressed team approves may be a live stream, and covers engagements from open
    requests.
  * **Amends R2, for the live view.** An admin of the owning group may always freeze, shrink or
    revoke it, although that removes a reader. A narrowing of the rows themselves is still R2's.
  * **How R8 is honoured.** What a reader has built on stays readable to them as a **copy**, which
    only the owner issues and which the reader keeps after the live view ends.
  * Which principals read a share, and how, belongs in `AUTHORITY.md` when the share is built.

## 1. Where we are

* **The 2026-11-12 default is not in the code yet.** At `55b524f37`, a default write follows
  D-V1: the agent's default team, else its human's, else the single writable team, else private
  with a `visibility_note`.
  * The function to change is
    `crates/epigraph-db/src/repos/claim_visibility.rs::resolve_visibility_choice`, in the
    `VisibilityChoice::Team(None) | VisibilityChoice::Default` arm.
  * This spec assumes the ruling lands. That makes "private" the common starting state, and
    makes this feature the main way work reaches a team.
* **App-callable acts (206).**
  * The definer `epigraph_share_claims_with_team(ids, group, reason)` is served as MCP
    `share_claims_with_team` and REST `POST /api/v1/claims/share-with-team`.
  * The definer `epigraph_publicize_claims(ids, reason)` is served as MCP `publicize_claims` and
    REST `POST /api/v1/claims/publicize`.
  * Both acts:
    * take 1 to 500 ids;
    * lock the rows, classify every id, and change nothing if any id is refused;
    * write one `security_events` row (`claim.shared_with_team` / `claim.publicized`).
* **Operator CLI acts** (`crates/epigraph-cli/src/operator/`). All run on the maintenance DSN,
  default to a dry run, and record a JSONL manifest that `reown-reverse` can replay.

  | verb | move | notes |
  |---|---|---|
  | `reown-claims` / `reown-linked` | public → the operator's personal group, still public | eligible only when every attached row is public |
  | `restrict-claims` | public → `('group', T)` | the admin privatization act |
  | `regroup-claims` (PR #794) | `('group', S)` → `('group', T)` | holds on `sealed`, `sealed-evidence`, `pinned`, `public-row`, `third-group`, `edge-would-widen`, `changed` |
  | `reown-workflows` (PR #783) | whole workflow lineages | `--visibility keep\|group`, `--catch-up`; holds plans that hand off a non-public row |
  | `hide-evidence` | evidence → the operator's personal group, pinned (110) | undone only by `reown-reverse` on its manifest |
* **Admin privatization pipeline.** `routes/privatization.rs` with the 080–082 plans, items and
  audit tables: preview, `plan_digest`, approve, apply, revert. Its plan shape is the model for
  section 4.8.
* **Gaps this spec closes:**
  * No app path shares a workflow (built since: section 3.2), a subgraph, or any table other than
    `claims`.
  * No app path moves team → team.
  * Nothing previews or undoes a share. `docs/runbooks/206-undo.sql` drops 206's functions and
    says in as many words that a share or publicize stays done.
  * There are two edge gaps (section 4.6):
    * an edge whose endpoint is a moved claim's **evidence** row is not re-met, by arm (d) or by
      206;
    * `harvester_sources` does not follow its fragments when a claim moves.
  * **A leak (section 4.6).** Neither 206 act recomputes the moved claim's cached DS belief. A
    value folded from sources the new audience cannot read is served to that audience. For a
    publicize, that audience is everyone.

## 2. Inventory of tenancy-bearing tables at `55b524f37`

**Counting rule.**
* A table is **tenancy-bearing** if any of these holds:
  * it carries `owner_group_id` (with or without `visibility`);
  * it carries a `group_id` that an RLS policy compares with the session's groups;
  * it carries an `agent_id` that an RLS policy compares with the session's principal.
* Separately listed:
  * tables with **no** tenancy that hang off a tenancy-bearing row (the leak surface);
  * the control plane, which is never shared.
* Counted from `CREATE TABLE` across `migrations/`, minus the two real `DROP TABLE`s:
  `edges_to_cull` (012) and `ownership` (084). That leaves **120 tables and 2 views**.

**Notation for the policy column:**
* "077 tier-A":
  * `<t>_tenancy` FOR ALL. Read: `epigraph_bypass()` ∨ `epigraph_definer_bypass()` ∨
    `visibility = 'public'` ∨ `owner_group_id = ANY(epigraph_session_groups())`. Write:
    `owner_group_id = ANY(epigraph_writable_groups())`.
  * Plus 115's RESTRICTIVE `<t>_delete_owner`, plus 126's elevated-session arms.
* "079 FORCE": row security binds the table owner too.
* "115 immutable": `<t>_owner_immutable`, `epigraph_owner_immutable_guard`. Only a privileged
  writer (a maintenance session or a definer it owns) may change `owner_group_id`.

**Notation for the share-behaviour column:** what happens to the row when a share moves its
root.
* **root:** the act moves it directly.
* **follows claim:** 070 arm (d), `epigraph_propagate_tenancy`; latest body in 168.
* **follows fragment:** 173's trigger.
* **meet:** the endpoint meet (070/072/120).
* **stays:** never moves with the claim.
* **never:** the act must refuse it.

### 2.1 Tables carrying `(owner_group_id, visibility)`: 28

There are 25 from 062's `tier_a`, plus `harvester_sources` and `harvester_audit_reports` (173),
plus `workflows` (183).

| # | table | how a row gets its owner today | RLS | share behaviour | dependencies |
|---|---|---|---|---|---|
| 1 | `claims` | Declared by the writer: `ClaimRepository::default_decl_for_author` / `resolve_write_decl`. A successor inherits from `supersedes` or `step_lineage_id` (`epigraph_claims_require_tenancy`, 070 → 074). | 077 tier-A, 079 FORCE, 115 immutable, 074 `claims_block_widening` (group → public needs `epigraph.allow_declassify`; a sealed claim never goes public) | **root** | every row below; edges; `claim_themes.theme_id`; labels and embeddings are columns on the row |
| 2 | `evidence` | 070 arm (c) `epigraph_inherit_tenancy_stmt` from the claim. 114 `evidence_attach_writer`: writer-owned on a public claim the writer cannot write. 554: a row that names its owner is that group's on a public claim, unless the claim is a team's its writer adds evidence for: then it is that team's. 110: a pin keeps the owner fixed. | 077 tier-A, FORCE, writer-owner guard | follows claim, **except** writer-owned on a public claim (stays) and pinned (stays, section 4.6) | edges with an evidence endpoint; `evidence_encryption`; `evidence_visibility_pins` |
| 3 | `edges` | `epigraph_edges_tenancy` (070 → 072 → 120) on INSERT. The meet of the endpoints: public–public epistemic gets `writer_group_id` (D8); public–public structural gets `('public', world)`; one private side gets that side's group; two groups get owner plus `co_owner_group_id`. A declared `('group', G)` is kept. | 077 bespoke (co-owner INTERSECTION on read, world arm on write), 115 `edges_delete_owner`, 117 `edges_update_owner`, immutable owner/co-owner/`writer_group_id` | **meet**: re-met by arm (d) only when the new meet is non-public; widened only by 206 publicize, and only for edges that equalled their meet | `edge_encryption`; BBAs keyed on edges (`mass_functions`) |
| 4–19 | `triples`, `entity_mentions`, `claim_versions`, `ds_combined_beliefs`, `ds_bayesian_divergence`, `claim_frames`, `harvester_claim_provenance`, `experiment_triples`, `experiment_entity_mentions`, `claim_clusters`, `claim_cluster_membership`, `claim_neighborhood_membership`, `claim_signature_revocations` (13); plus `mass_functions`, `reasoning_traces`, `challenges` (3) | Arm (c): stamped from `claim_id` after every INSERT, over any declaration (074 `*_require_tenancy`). `mass_functions` and `reasoning_traces` are 114 writer-owned on a public claim. `challenges` is 168 writer-owned for an outsider. | 077 tier-A, FORCE, 115 immutable (not on the writer-owned three, which have 114's writer-owner guard) | follows claim; writer-owned rows stay while the claim is public; an outsider's challenge always stays | `claim_versions` → `claim_version_encryption`; `claim_cluster_membership` → `graph_clusters` (untenanted); `claim_neighborhood_membership` → `graph_neighborhoods` (untenanted); `mass_functions` → `frames` |
| 20 | `harvester_fragments` | Declared at harvest (root trigger). Re-stamped by arm (d) through `harvester_claim_provenance`. | 077 tier-A, FORCE, 115 immutable | follows claim **through provenance**. A fragment shared with a claim that is not moving is a shared node; `restrict.rs::TABLE_ROLES` calls it `SharedNode` and puts it back. | `harvester_audit_reports`, `harvester_sources` |
| 21 | `harvester_audit_reports` | 173 `epigraph_audit_report_inherit_tenancy`: the fragment's pair. | 173 (077 shape), FORCE, immutable; the app role holds SELECT only (118) | **follows fragment** (`epigraph_fragment_audit_reports_follow`) | — |
| 22 | `harvester_sources` | 173 root trigger (`epigraph_root_require_tenancy`): declared. | as row 21 | root. **Does not follow its fragments.** | `harvester_fragments.source_id` |
| 23 | `workflows` | 183: declared by the ingest (`epigraph_root_require_tenancy`); backfilled from the plan's level 0–2 `executes` targets. | 183 `workflows_read/insert/update/delete_owner`, FORCE, `workflows_owner_immutable` and `workflows_visibility_immutable` (maintenance only), 126 refusal-only arms | root. **Not propagated to:** `epigraph_node_tenancy` treats a workflow endpoint as tenancy-less, so `executes` edges take their claim's tenancy | `executes` edges → plan claims; `behavioral_executions`, `workflow_executions`, `tasks` (untenanted); 202 `epigraph_workflow_name_has_hidden_rows` |
| 24–27 | `frames`, `contexts`, `perspectives`, `communities` | Instance-wide registries: `TenancyDecl::instance_wide()` = `('public', world)`; group ownership is admitted. | 077 registry variant (world arm on write), FORCE, 115 immutable, 117 `<t>_update_owner` | root, rarely private | `mass_functions.frame_id`, `claim_frames`, `ds_*` |
| 28 | `recall_events` | Carries 062's columns, but the policy is **principal-keyed** (`agent_id = epigraph_principal_id()`). | 077 bespoke | **never**: one agent's search text and returned ids | — |

### 2.2 Tables keyed on `group_id`: 4

`claim_encryption`, `claim_version_encryption`, `evidence_encryption`, `edge_encryption`.
* They hold wrapped key material per `(group, epoch)`.
* Policy: 077 `<t>_tenancy`. Read is session groups; write is writable groups. Plus 115's
  RESTRICTIVE delete.
* Share behaviour: **never**. A sealed row's key is bound to its group, and moving it means
  re-wrapping under the target's epoch.
* Every act refuses or holds a sealed claim, sealed evidence, or a sealed edge (section 4.4).

### 2.3 Side tables that steer or record tenancy

| table | role | RLS | relevance |
|---|---|---|---|
| `evidence_visibility_pins` | a pin: arm (c) and arm (d) never widen the evidence row or move its owner | ENABLE+FORCE; read by bypass or definer; INSERT/DELETE by maintenance only | pinned evidence **stays** (section 4.6) |
| `privatization_plans`, `privatization_plan_items`, `privatization_audit` | frozen selection, `plan_digest`, four-eyes approval, revert | FORCE, policies 087/088 | the shape section 4.8 reuses |
| `security_events` | the audit sink for every act | 077 append and read policies; prefix reservations (117 `cascade.`, 123 `platform.`, 207 `bug_report.`) | new acts get a reserved prefix (section 4.7) |
| `tenancy_backfill_progress`, `tenancy_undeclared_writes`, `tenancy_transcription_log`, `tenancy_exempt` | ledgers | the app role holds no write (118) | `tenancy_exempt` is the registry the ratchet in section 7.2 extends |
| `atlas_layout_runs`, `atlas_layout_regions`, `atlas_layout_themes`, `atlas_layout_theme_links` | public-only theme layout (197) | none: aggregates of public rows, served only while `visibility_epoch` equals the public row's `readable_set_epochs.narrowed_n` | section 6.1 |
| `readable_set_epochs` | how often each group's readable rows changed (452; 197's and 210's Atlas-named counters before it) | ENABLE+FORCE; the app role holds SELECT only, the writes are maintenance-owned definer triggers' | section 6.1 |


### 2.4 Registered exemptions: `tenancy_exempt`, 12 rows seeded by 069

These rows carry no tenancy columns. Each was argued and reviewed. 173's `DELETE` names two
harvester tables that 069 never seeded, so it is a no-op on a fresh database. The registry stays
at the 12 rows pinned by `tenancy_coverage.rs::REGISTRY`.

| table | residual (069, as amended) | consequence for a share |
|---|---|---|
| `claim_themes` | centroid and `claim_count` span tenants | a shared claim's `theme_id` keeps pointing at a corpus-wide theme; no move needed, and the residual is unchanged |
| `agents`, `jobs`, `claim_encryption`, `claim_version_encryption` | identity, queue, sealed keys | not content |
| `experiments` | `protocol` disclosed the design for a private hypothesis | exempt when this was measured. Since migration 426 an experiment carries its hypothesis claim's tenancy and its results carry the experiment's, and both **follow** the hypothesis when it is shared or publicized |
| `counterfactual_scenarios`, `learning_events`, `match_candidates` | free text about two claims | do not follow. `match_candidates` is a near-duplicate oracle and stays exempt. Since migration 538 a `learning_events` row is read with its challenge and claims |
| `behavioral_executions` | a private step's `goal_text` and `goal_embedding` | since migration 240 (after this measurement) a run carries its workflow's tenancy and follows it; a run of another plan naming a moved step does not |
| `alternative_set`, `alt_set_decisions` (views) | closed by 077 (`security_invoker = true`) | follow `edges` and `claims` |

### 2.5 Untenanted dependencies

These rows have no tenancy columns and no RLS, and they reference tenancy-bearing rows. A share
neither moves them nor needs to. Each one is either a leak that already exists whatever a share
does, or a stale aggregate. `experiment_entities` and `tasks` have since gained row security
without tenancy columns: migrations 442 and 485 make them maintenance-only, so no application
session reads them. So has `events`: migration 538 lets a session read a row with the records it
names. Four other
exceptions have since gained tenancy columns and row security:
`provenance_log` (migration 421; it follows a shared record, see its row below),
`experiment_results` (migration 426; it follows its experiment, section 2.4),
`papers` (migration 246; since migration 406 a share or publicize moves or merges a paper row
with the last of its claims, see its row below) and `harvester_enriched_concepts` (migration
347, which references nothing at all, and which no share unit moves).

| table(s) | references | note |
|---|---|---|
| `papers` | `asserts` / `authored` / `processed_by` edges | Since migration 246 a private ingest's paper row carries the ingest's tenancy and its edges take the meet with it. Since migration 406 a share or publicize that leaves nothing the paper references narrower than the target moves the paper with its claims: in place when the target scope has no row of its document key, else merged into that row (edges re-pointed, ingest records kept, an audited and revertible `paper_merges` record). Taking those claims back takes a paper moved in place back too, unless something outside the group relies on it (migration 570). A paper with a claim still private stays its group's, and so do its edges. |
| `entities`, `experiment_entities`, `entity_merge_candidates` | `entity_mentions`, `experiment_entity_mentions` | the entity registry is instance-wide; mentions carry the tenancy. `experiment_entities` is maintenance-only since migration 442 |
| `graph_cluster_runs`, `graph_clusters`, `cluster_centroids`, `cluster_edges`, `cluster_labels`, `graph_neighborhoods`, `neighborhood_edges` | `claim_cluster_membership`, `claim_neighborhood_membership` | aggregates; section 6.2 |
| `workflow_executions`, `tasks` | `workflows` (by `workflow_id`, no FK) | execution telemetry; section 3.2. `tasks` is maintenance-only since migration 485 |
| `events`, `webhook_subscriptions` | event payloads name claim ids | `webhook_subscriptions` is agent-keyed: `routes/webhooks.rs::deliver_event` drops events naming a claim the subscriber cannot read (`ClaimRepository::hidden_claim_ids`); section 6.4. Since migration 538 `events` has row security: a row is read with the claims and edges it names |
| `provenance_log` | the claim, evidence or edge a row is about | tenanted since migration 421, and it moves with a share: a row takes its record's tenancy. A share therefore also lets the team read the EARLIER values that patches replaced, for every record that moves: the claim, its saved revisions (taken along by default), their evidence, and each edge whose two ends both move in the share. When one end stays behind or moves later, the edge's earlier patches stay with the readers of both groups. Taking the share back returns those rows with the records (migration 457; `claim-visibility-controls.md` §4.2) |
| `factors`, `bp_messages`, `trace_parents`, `source_artifacts`, `analyses`, `gap_analyses` | various | not reached by any share unit; listed so that the ratchet's "no columns" set is explicit. `source_artifacts` is maintenance-only since migration 537 |
| `harvester_enriched_concepts` | none (no foreign key in or out) | tenanted since migration 347 (root posture: declared at write, row security as `harvester_fragments`), but not reached by any share unit: no claim, fragment or source names a concept, so a share moves none |

### 2.6 Control plane: never shared (22 tables with RLS, plus credentials)

The 22 tables with RLS:
* `groups`, `group_memberships`, `group_key_epochs`, `group_role_bindings`
* `agents`, `agent_prompt_blobs`, `agent_prompt_snapshots`, `agent_prompt_snapshot_parts`,
  `agent_succession`
* `operator_links`, `instance_admins`, `platform_roles`, `role_assignments`, `role_agents`
* `person_authenticators`, `passkey_enrollments`
* `elevation_tickets`, `elevation_sessions`, `elevated_access`, `pending_admin_acts`
* `jobs`, `rls_canary`

The credential and OAuth tables locked down by 118 are also never shared. The generic primitive
(section 3.4) refuses every one of these by name.

**Totals.**
* 28 tables carry `(owner_group_id, visibility)`; one of them, `recall_events`, is
  principal-keyed.
* 4 tables are keyed on `group_id`.
* So **32 tables** carry a tenancy column, and **27 of them can ever be moved by a share** (the
  28, minus `recall_events`).
* Of those 27, **7 are roots**: `claims`, `workflows`, `harvester_sources`, and the four
  registries.

## 3. Units of sharing

Every unit resolves to the same thing: a **frozen item set** of root rows in one source group,
plus the closure rules below. The act then moves the roots, and the database moves the rest
(arm (d)) or the act's own body does (edges, fragments, sources). The rest of the spec states
everything in terms of that set.

### 3.1 Claim set

* **Input:** up to 500 claim ids per call. That is 206's cap, which bounds the lock set of one
  transaction.
* **Items:**
  * each id, after the visibility check (an unreadable id is `not_found`, never "exists but
    forbidden");
  * plus the **lineage hull**, unless the caller opts out (included by default, R9).
* **The lineage hull.** The `supersedes` chain in both directions, plus `step_lineage_id`
  siblings, to a fixed point (migration 456, `epigraph_share_claims_with_team(.., p_hull)`).
  * The problem it solves: share a successor and leave its predecessor private, and every team
    member reads a `supersedes` UUID that resolves to nothing. That is an existence oracle on
    the private corpus.
  * Hull members that are not in the source group, or are sealed, are **held** (refused with a
    reason). They are not silently dropped. Two exceptions: a revision the caller cannot READ is
    not mentioned at all, because naming it would be the oracle; and a rejected proposal stays
    behind, with whatever lies past it.
  * **Warning, shown by the tool and its preview:** the team will be able to read the earlier
    values of everything shared (what each edit replaced, `provenance_log`, section 2.5), not only
    the current text. Earlier versions are included by default. `hull: false` leaves them out, and
    the shared claims' own old values are still readable by the team then. Undoing the share ends
    that access.
  * Not 080's `epigraph_content_lineage_hull`: that reads every group's rows, so its answer and
    its size would tell the caller about revisions they may not read, and it takes no lock. 456's
    walk reads the source group's rows only and locks each round before it reads the next.
    Since 479 the act first locks, in one id-ordered statement, everything the walk will reach
    and the claims at the other end of the edges it recomputes, and the public claims that the
    authors 476 takes along are credited on, as a narrowing or a publicize locks its own claims.
    The claims downstream of the share (section 4.6) are locked in that same statement.
    Since 545 the claims that move are locked against links being written to them too, in
    short turns: one that stays in use is answered `VIS04`, retry.
  * No truncation: the call is refused (`VIS03`) past 500 rows in all. The undo works from the
    audit row's `claim_ids`, which names every moved revision, and never re-walks the hull.

### 3.2 Workflow

* **Input:** a `canonical_name`.
* **Items:**
  * **every generation** of that name (all `workflows` rows);
  * the level 0–2 plan claims each generation `executes`: thesis, phase, step;
  * the `step_lineage_id` siblings that `evolve_step` created;
  * every plan edge between those claims.
* **Why all generations.** After a partial share, 202's
  `epigraph_workflow_name_has_hidden_rows` returns true for every teammate. Teammates' `add_step`,
  `delete_step` and `ingest_workflow` on the name are then refused, and `find_workflow` resolves
  the head to the latest generation *they* can read, not the real one. A head-only share would
  break the lineage for the very team it was shared with, so none is offered (R10).
* **Level-3 operation atoms** are content-addressed (`atom_id`) in the namespace every document
  shares, so they are not the plan's own.
  * An atom whose tenancy is the source group **and** that only this lineage references follows
    the plan.
  * Any other atom is held as `shared-atom`. This is reown-workflows' "claims shared with other
    plans" hold, kept as is.
* **Executions.** A row's execution records (`behavioral_executions`, since 240) and outcome
  reports (since 363) carry the workflow's tenancy and follow it, except the ones their reporter
  owns. So a share takes other people's outcome reports along, and its preview names them:
  `reports_by_others` counts the ones not the caller's own and `reports_by_others_named` gives
  the first 100 of each generation with their reporters. An execution record keeps no author;
  it is in `records_moved` only. `workflow_executions` and `tasks` carry no tenancy; since migration 485 no
  application session reads or writes `tasks`. `workflow_runs` stay their starter's.
  * Outcome counters live in `workflows.metadata` and move with the row.
* **Catch-up.** A generation ingested into the source group after the share. 202 already refuses
  a teammate's write to a lineage with a hidden row, so the lineage cannot fork silently. Sharing
  the workflow again moves what is still at home: rows already with the team need nothing.
* **Why it needs a new definer.** The `workflows` row cannot be moved by arm (d), and 183's two
  immutability triggers refuse every non-privileged change. A definer owned by
  `epigraph_maintenance` is admitted, which is how 206 gets past 115.
* **Built (migration 524).** `share_claims_with_team {workflow_id}` shares the lineage of any
  generation's id, with a dry run, all or nothing; claims shared by id or by selection take the
  rows along once the team can read the whole plan, and the answer's `workflows` says what stayed
  and why. `narrow_claims {to: "private", workflow_ids}` is the undo (R7, R8, R12). A share
  by `workflow_id` takes the level-3 atoms only this lineage uses along (question 8, decided); the
  plan lists the others.
* **Publishing a workflow (migration 568).** Publicizing plan claims leaves the rows in their
  group, and the answer lists them as `refused_not_named`. The row becomes public only when the
  person names it: `publicize_claims {workflow_ids}`, in the same call or later. The whole lineage
  goes or nothing does, once every plan claim the person reads is public, by a live admin of the
  row's group. Its run records and outcome reports go with it, except the ones their reporter owns;
  the preview names other people's reports as a share's does. The submitter's id shows. Later
  generations, steps, run records and reports are public too, unless they are written as private.
  Parts the person cannot read are left out, and the preview says so. `narrow_claims` does not take
  a published row back; it lists it (`refused_stays_public`) when it takes plan claims of it back.

### 3.3 Subgraph

* **Definition.** A subgraph is the closure of a **selection**:

  ```
  selection := { seeds: claim ids                       -- or
                 label: { all_of: [..], any_of: [..] }  -- or
                 root: claim id,
                 traverse: { relationships: [..], direction: out|in|both, max_depth: 1..8 } }
  ```

* **Evaluation.**
  * The selection is evaluated **on the caller's stamped connection**, so it can only reach
    rows the caller can read. It is then filtered to rows owned by the source group.
  * Relationship names are case-normalized, as 080's closure must be: 011 documents 36,791
    `DERIVED_FROM` rows next to `derived_from`.
  * The result goes through the lineage hull (3.1) and is frozen as plan items with a digest
    (4.8).
  * **Why a frozen set.** A label query re-evaluated at apply time is a different set: the 080
    header calls the alternative "too racy to evaluate once at preview and again at apply".
* **Boundary edges (R5).** These are edges with exactly one endpoint in the item set.
  * They are **included**: each one is a plan item, with its before-image in the manifest.
  * Each is set to the most restrictive meet of its endpoints, and never widened.
  * The preview reports them by class, and nothing is decided silently.

  | other endpoint | after the move (arm (d) or the act's body) | team reads it? |
  |---|---|---|
  | public node | `('group', team)` | yes, and it already could read the public end |
  | private in the **source** group, staying | co-owned (072 meet): the owner is the group of the edge's `source_id` endpoint and the co-owner is the group of its `target_id` endpoint; one is the home group, the other the team | **no**: co-ownership is an intersection, and the team is not in the source group |
  | private in a **third** group | co-owned by the third group and the team | only principals in both |
  | sealed | the claim is held | n/a |

  There is no `on_boundary` option. The private endpoint is not pulled in. A caller who wants
  it shared selects it, which makes the edge an interior edge.
* **Evidence-endpoint edges.** These are edges whose endpoint is a moved claim's evidence row,
  not the claim. Arm (d) joins only on claim endpoints (`JOIN changed ch ON x.source_id = ch.id
  AND x.source_type = 'claim'`), so it leaves them at the old meet.
  * `operator/restrict.rs` documents this gap and re-meets them itself; 206 does not.
  * For a share, the stale edge stays `('group', home)`, which fails closed: the team misses an
    edge.
  * For an undo, which narrows, a stale edge would be a leak. So the act's body re-meets them
    in both directions, at the most restrictive meet (R5; phase P1).

### 3.4 Any private table: the generic primitive

* **Roots only.** A derived row moved directly does not stay moved: the next INSERT for the same
  claim fires arm (c), and `epigraph_inherit_tenancy_stmt` re-stamps every row of that claim back
  to the claim's tenancy.
* **The registry.** The primitive is a migration-owned table, `tenancy_share_registry`, which the
  app role reads only. One row per tenancy-bearing table:

  ```
  table_name text PK, behaviour text CHECK (behaviour IN
    ('root','follows_claim','follows_fragment','meet','writer_owned','pinned',
     'principal_keyed','group_keyed','registry','never')),
  unit_resolver text,   -- the definer that expands a root into items, NULL if not a root
  reason text NOT NULL
  ```

* **What may be shared:**
  * Only `behaviour = 'root'` tables can be named:
    * `claims`, through 3.1 and 3.3;
    * `workflows`, through 3.2;
    * `harvester_sources`, which moves its fragments' claims through 3.1, then the source;
    * `frames` / `contexts` / `perspectives` / `communities`, only when group-owned (open
      question 14).
  * Every other table is refused with `SHR10 not a root: shares follow <root>`.
* **A ratchet** keeps the registry complete (section 7.2): any table with `owner_group_id` and
  no registry row fails CI. A table added later cannot fall outside the feature by omission.

## 4. Semantics

### 4.1 Transitions

| from → to | act | narrowing? | status today |
|---|---|---|---|
| private (home) → team | `share` | no, for practical purposes: readers go from the home group to the team (section 4.5) | claims: 206. Others: new. |
| team A → team B | `move` | only if some reader of A cannot read B (`readers_losing > 0`); then maintenance-only (R2) | CLI `regroup-claims` / `reown-workflows` only. **R2:** app-callable when nothing narrows. |
| team → public, private → public | `publicize` | no | claims: 206 (D-V2). Others: new. |
| public → group, team → private | privatization | yes | **Maintenance-only (R2)**: CLI `restrict-claims`, admin privatization pipeline. The app exception (migration 396, section 4.5): `narrow_claims`, on a person's own claims when `readers_losing = 0`, or on any claim inside the undo window of the person's own publicize or share of it (R3, R7), refused once others have built on them (R8). |

### 4.2 Who may do it

The roles:
* **author:** `claims.agent_id`, or the workflow's ingesting principal.
* **operator:** the live human of the authoring agent, `epigraph_human_of(agent, true)`.
* **operated agent:** an agent acting under an operator link.
* **source admin / target writer:** live memberships, read through `epigraph_live_memberships`.

| act | rule (this spec) | today (206) |
|---|---|---|
| share private → team | a **human** (R1) who is a live writer or admin of the home group, which owns the claim (control follows the owner group; writing the claim confers none), and who writes the target by **own** membership (`via = 'own'`) | since migration 455: a registered person, refused while a home reader would lose the claim (`refused_share_readers_losing`). Since 430: a live writer or admin of the home group, whoever wrote the claim (`refused_not_writer`); the target is taken by `via = 'own'` only (242). Before 430 the arm was author **or** home admin (`refused_not_author`). |
| move A → B | a **human** (R1) with its own live admin membership of A and writer membership of B; refused when `readers_losing > 0` (R2) | not app-callable |
| publicize | a **human** (R1) with its own live admin membership of the owning group (D-V2) | D-V2, and only for a registered person since migration 455 (`refused_not_human`) |
| undo a publicize | inside the window (R3): the registered **person** who publicized, signed in as themselves, whoever wrote the claims, with a live membership (any role; admin is not required) of the owning group; refused if anyone outside the owning group has built on it (R8). After the window, or when refused: maintenance only. | `narrow_claims` with `to: group` (migration 396, row below) |
| undo a share or move | undo a share, inside the window (R7): the registered **person** who shared, signed in as themselves, whoever wrote the claims, back to their home group (no admin role of the team is required); refused if anyone outside the home group has built on it (R8). A move is not app-callable, so neither is its undo. After the window, or when refused: maintenance only (`reown-reverse`), which keeps attached claims in the team (R4). | share: `narrow_claims` with `to: private` (migration 396, row below); move: none |
| narrow own claims (`narrow_claims`, migration 396) | a **person** (a human principal, not an operated agent) on a claim it wrote or an agent it operates wrote, or (since 455) one its own share or publicize moved; `group` (public → its owning group) needs a live membership of that group, `private` (team → home) goes to the caller's home group; admitted when `readers_losing = 0` (claims of its own only), or inside the undo window of the caller's own act naming the claim, unless built on (R8) | claims only, one call of up to 500 ids, all or nothing |

* **Operated agents (verified at `55b524f37`).** 206's classification together with
  `epigraph_writable_teams`'s `operator` arm lets an operated epiclaw agent move work it authored
  from its operator's personal group into **any team its operator writes**. The two pieces are:
  * `WHEN c.agent_id IS DISTINCT FROM v_principal AND NOT v_home_admin THEN 'refused_not_author'`
    passes for the author;
  * the `via = 'operator'` row admits the team.

  This matches D-V3: the agent could have written into that team in the first place. It does
  not match the premise of 2026-11-12, that the **operator** chooses what leaves private.
* **R1 closes it.** P1 changes both 206 definers:
  * each refuses, with a new outcome `refused_not_human`, unless
    `epigraph_is_human_operator(epigraph_principal_id())` holds;
  * the author arm is dropped from share;
  * the target team must be writable by the caller's own membership.

  D-V3 is untouched for **writes**: an operated agent still writes into its human's teams. R1
  removes it only from the acts that move existing work.

* **Migration 242 lands part of R1** (backlog ecd842bf): both acts refuse an operated agent
  (`epigraph_human_of(caller, false)` is another agent) with `refused_not_human`, and share
  takes the target by `via = 'own'` only.
* **Migration 455 completes R1 on both acts**: `refused_not_human` unless
  `epigraph_is_human_operator(epigraph_principal_id())` holds, so an agent that belongs to no
  human, and a person whose client is suspended, are refused too. The front ends refuse first a
  request that is not a person's own sign-in: a stdio session, an agent client's token, a
  delegated run token (`AuthContext::is_persons_own_token`). It also holds what a share or
  publicize must not carry (a sealed version, unpinned sealed evidence, a sealed edge, a rejected
  proposal; for publicize, an unreviewed one), applies R2 to share, and lets a person who still
  carries an operator link share only what they wrote out of the operator's group.
* **Migration 430 replaces the author arm** (umbrella backlog 2e2c3ec3): share admits a live
  writer or admin of the home group, which owns the claim, whoever wrote it, and refuses an
  author with no write membership of it (`refused_not_writer`). It widens who may share out of
  a multi-writer home group to that group's writers, as control by the owner group intends.

### 4.3 All or nothing

* **One call or one batch is atomic,** in 206's pattern:
  1. lock the rows `FOR NO KEY UPDATE` in id order;
  2. classify every item;
  3. if any item is refused, return the classification and change nothing;
  4. otherwise update, re-checking the classified owner. A short count raises `VIS04` (40001).
* **A plan larger than 500 roots** is applied in batches, each one atomic. Plan state
  (`pending → applying → applied | failed`) and a cursor make a partial apply **visible and
  resumable**, never silent. This is privatization's `cursor_kind` / `cursor_id`.
* **`on_conflict`:**
  * `abort` (the default) holds the whole plan if any item is held at preview or at apply;
  * `skip` drops held items from the plan, recomputes the digest, and needs a fresh preview.
  * There is no `reassign` (privatization has one). A share never picks a different owner than
    the one the caller named.

### 4.4 Sealed rows

* **Refused, as in 206 and `regroup-claims`.** Classes:
  * `refused_sealed` (claim);
  * `held: sealed-evidence` (`evidence_encryption`);
  * `held: sealed-edge` (`edge_encryption`);
  * `held: sealed-version` (`claim_version_encryption`).
* **Why.** The ciphertext is wrapped for the source group's key epoch. Moving the row without
  re-wrapping makes it unreadable to its new owner (a black hole), or leaves the old group
  holding the key.
* **Sharing sealed content is a separate act:** unseal, share, then re-seal under the target's
  epoch. It is not in this spec.
* **For publicize**, 074's `claims_block_widening` stays the backstop: a sealed claim cannot go
  public by any path.

### 4.5 Widening and narrowing

* **Rule:** an act is a **narrowing** if any principal who reads a row before the act cannot
  read it after.
* **The preview computes `readers_losing`**: the count of live readers of the source group who
  are not readers of the target.
* **R2, as amended by the operator's rulings recorded in backlog c83619e4 and of 2026-12-22: an
  app session narrows a person's own claims when nobody loses them, and takes back a person's
  own act inside its undo window, whoever wrote the claims.** Every other narrowing is maintenance-only: a nonzero
  `readers_losing` outside the window refuses with `SHR11 narrowing: maintenance only` and names
  the CLI verbs that do the move (`restrict-claims`, `regroup-claims`). There is no
  acknowledgement flag in the app. A maintenance verb (`regroup-claims`, `restrict-claims`,
  `reown-reverse`) may narrow, and it still prints the count and requires
  `--acknowledge-readers-losing`, which is privatization's `acknowledge_author_loss` applied
  to readers.
* **The person's narrowing (migration 396, `epigraph_narrow_claims`; MCP `narrow_claims`, REST
  `POST /api/v1/claims/narrow`).** Claims only, by explicit ids (1 to 500), all or nothing, one
  `claim.narrowed` audit row:
  * `to: group` takes PUBLIC claims back to `('group', owner)`, the inverse of publicize; the
    caller must be a live member of the owning group. `to: private` takes TEAM claims back to
    the caller's home group, the inverse of share. A public claim goes to `group` first, so each
    call is the inverse of exactly one widening act.
  * **Who:** a person (309's human principal) that is not an operated agent, on a claim it
    wrote or an agent it operates wrote. Another agent's claim is refused (`refused_not_own`),
    with one exception below.
  * **Taking back one's own act on someone else's claim** (R12, migration
    455). The
    person who shared or publicized the claim may narrow it inside the window. It is admitted by
    the window alone, never by `readers_losing = 0`, and R8 is checked even when no reader loses
    it. The act must still be what gives the claim its audience: a later publicize, share or
    narrowing of the same kind, by anyone, spends it. The claim's author has no window for
    someone else's act, so past it, or once built on, only an operator takes it back.
  * **Who takes an act back** (455): the caller R1 asks for, a registered person signed in as
    themselves. The definer refuses anyone else (`refused_undo_not_human`); it cannot see how the
    caller signed in, so both front ends refuse an agent client's token naming the person, a
    delegated run token and a stdio session, after the definer has said which narrowings are
    undos. `to: group` always is one; `to: private` is one when a `claim.shared_with_team` row,
    of any age and by anyone, names the claim and its current group. A claim written into a team
    and never shared keeps the rule before 455: any sign-in of its author's narrows it when no
    reader loses it.
  * **`readers_losing`**, computed in the definer: group S → group T counts the candidate
    readers of S (its unrevoked members and the agents they operate) that read S and do not
    read T by the resolved viewer's rule (live memberships with their lapse and role-derived
    arms, and the operated-agent team arm), plus one per live role binding on S with no binding
    of the same role on T (role-derived readers are not enumerated). Leaving public counts the
    guest audience and every agent that does not read T, a group's author nodes excepted
    (migration 474), so it is never 0.
  * **Admitted** when `readers_losing = 0` (`admitted_by: no_reader_loses`, or
    `undo_no_reader_loses` when the claim had been shared), or when a
    `claim.publicized` (for `group`) or `claim.shared_with_team` (for `private`) audit row by the
    caller names the claim and its current groups and is younger than
    `share_settings.undo_window` (default 48 h, maintenance-written; no row, no window), and
    nobody outside the narrower audience has built on the claim since (R8: a writer-owned
    evidence row, BBA, trace or challenge, or a BBA, challenge or signed edge by an agent that
    does not read the target); `admitted_by: undo_window`. Inside the window but built on, the
    refusal is `SHR13 built on: maintenance only`. The act first waits for the links being
    written to the claim (545). A signed edge that lands during that wait does not count: the
    links are read before the request takes a lock, and kept for all its tries. The act goes
    through and the edge takes the claim's new audience. A new request made later sees the edge
    and is refused. Evidence, a BBA, a trace or a challenge that lands during the wait refuses,
    as one from before does. Residual: an unsigned edge, or an evidence row
    or trace a member of the source group wrote through its membership, is not seen by R8.
  * Those audit rows are written by the definers only (a restrictive policy on
    `security_events`, whose privileged arms also pin `created_at = now()`), so an app session
    cannot forge a window; and a row counts only when dated between 396's apply time
    (`share_settings.audit_trusted_from`) and now, so one appended before 396 or dated in the
    future opens nothing.
  * **Dependent rows** narrow with the claim through 070 arm (d); the edges on the claims'
    evidence are re-met by the act (declared edges by 284's rule; an edge off its meet keeps
    the intersection of its tuple and the new meet). Nothing is refolded.
  * **Sealed rows hold it** (455) as they hold a share: a sealed claim, saved version, unpinned
    evidence or edge refuses the narrowing by the same name (`refused_sealed*`, section 4.4).
  * **What "narrowing" guarantees per direction.** `to: group` (public → the owning group) is a
    pure narrowing: the group's readers are a subset of the public audience, so no row is
    widened and a value folded for the wider audience leaks nothing to the narrower one.
    `to: private` (team → home) is a narrowing for the claim's audience, but the home group's
    readers need not be a subset of the team's (an agent with its own membership of the
    person's home group that does not read the team). Rows the claim carries from the team to
    home that the person did not write (a teammate's evidence or trace R8 does not see, a
    cached fold over the team's evidence) become readable to such an agent. The undo window
    bounds this to what was added while the claim was in the team; when that matters, the
    operator's `regroup-claims` is the alternative.
* **Private → team** is a narrowing only for readers of the home group who are not in the team.
  A personal group's readers are the human and its role-attached agents. The human must write
  the target (R1), so the set is normally empty. When it is not, R2 applies: the share is refused
  (`refused_share_readers_losing`, migration 455). The agents the sharer operates, or operated, do
  not count: they are part of the human (R11).
* **Team → team** is always computed this way. Under R2 and R6 the app performs it only when
  the target's readers include every reader of the source.
* **Publicize** never narrows.
* **The app exceptions are a person's own claims with no reader losing them, and the undo window
  of a person's own act (R3, R7).** Undoing a share, move or publicize inside the window is allowed, and only while
  nobody outside the original audience has built on it (R8). For claims this is
  `narrow_claims` (above); for the plan units, 4.8.

### 4.6 How dependent rows follow

| dependent | on share / move (group → group) | on publicize (group → public) | why |
|---|---|---|---|
| the 16 claim-derived tables of 2.1 rows 4–19 | follow (arm (d)) | follow | the database already does it; the act adds nothing |
| writer-owned `evidence` / `mass_functions` / `reasoning_traces` | none exist on a private claim (arm (d) cleared the flag when the claim left public) | stay the writer's, public | 114: an attachment to a public claim belongs to its writer |
| an outsider's `challenges` row (168) | stays the outsider's, public | stays | R-CH1: privatizing or re-owning a claim never drags an outsider's challenge into the claim's group |
| **pinned evidence** (110) | **stays** `('group', pin owner)` | **stays group** (206 reports `evidence_kept_private`) | see below |
| edges incident to a moved claim | re-met by arm (d) (non-public meets only) | 206 recomputes, widening allowed, **only** for edges whose tuple equalled their meet beforehand; a declared `('group', G)` edge is kept | 072/120: visibility never widens by accident |
| edges incident to a moved claim's **evidence** | **re-met by the act's body (new)** | likewise | the arm (d) gap, section 3.3 |
| `harvester_fragments` | follow through provenance; a fragment also feeding a claim that is not moving is **held** (`shared-fragment`), unless that claim is already at the destination (migration 242: co-citing claims shared in separate calls must not strand the fragment). Publicize: 218's arm (d) guard holds a group fragment another group claim cites; one whose other citers are all public goes public (its owner does not change) | same | otherwise the other claim's fragment changes owner under it |
| `harvester_audit_reports` | follow the fragment (173) | follow | — |
| `harvester_sources` | **moved by the act's body (new)** when all its fragments now agree, using 173's derivation rule; otherwise held (`source-mixed`) and reported | same | otherwise a harvested source stays private while all its claims are public |
| cached belief on the moved claim (`claims.belief` / `plausibility` / `pignistic_prob`, `ds_combined_beliefs`, `ds_bayesian_divergence`) | **recomputed by the act (new)** | **recomputed by the act (new)** | see "The DS cache" below |
| `papers`, structural `authored` / `processed_by` edges | widened with the claims (406): in place, or merged into the public row of its key, once nothing the paper references stays private; otherwise untouched | likewise, into the team (or merged into the team's row of its key) | 2.5; migration 406 |
| group author nodes (`agents.scope_group_id`) of the moved claims and documents | widened, or merged into the public node with the same recorded ORCID; a name match is kept and reported (476) | likewise into the team, and only when everything the node touches is readable by the team | [papers-tenancy-followup.md](papers-tenancy-followup.md), section 8 |
| `experiments`, `experiment_results` | follow the hypothesis claim (426) | follow | 2.4; the database does it, the act adds nothing |
| `counterfactual_scenarios`, `learning_events`, `match_candidates` | untouched | untouched | exempt (2.4) |

**Why pinned evidence stays group in #784, and must stay group here.**
* A pin is how `epigraph-operator hide-evidence` keeps a chosen evidence row hidden while its
  claim stays as it is.
* 110's header (section 2, "WHY THE OWNER DOES NOT FOLLOW THE CLAIM") records the measurement
  that rejected the alternative:
  * letting the pinned owner follow the claim kept `visibility = 'group'` in the column;
  * but the set of **readers** changed: after a move, the operator read 0 of its hidden rows and
    the new owner read 1;
  * that is "a widening in everything but the column name".
* So the owner is fixed at the hide, and only an explicit unhide (`reown-reverse` on the hide
  manifest) moves it.
* A share is exactly the claim-owner change that analysis covers. The team gets the claim and
  not the hidden evidence, which is what the hide asked for. The preview lists the count.

**The DS cache: a leak that 206 leaves open today.**
* **The rule it breaks.** A BBA may enter a claim's *cached* belief only if every source of it is
  at least as widely readable as the claim. That means public, or (for a non-public claim) owned
  by the claim's own group, and never a co-owned edge. The rule is
  `crates/epigraph-db/src/repos/derivation_scope.rs::CACHE_ADMISSIBLE_SQL` ("is at least as
  widely readable as the claim"), applied when the cache is written by
  `crates/epigraph-engine/src/derivation_scope.rs::retain_for_cache`.
* **What 206 does.** Neither act recomputes the cache, so the value folded under the old tenancy
  is served under the new one:
  * **publicize:** a value folded while the claim was `('group', G)` can include BBAs from
    pinned evidence and edge-factor BBAs from G-private sources. It becomes readable by
    everyone.
  * **share:** sources left in the home group (pinned evidence, and private claims whose edges
    are now co-owned) stop being admissible, but the old value moves to the team.
  * `ds_combined_beliefs` and `ds_bayesian_divergence` rows follow the claim (arm (d)) with
    their values already folded.
* **The fix.** Every act recomputes the cache of each moved claim in the same transaction, after
  the move. Using `edge_factor::recompute_claim_cached_belief`, or vacating where
  `derivation_scope::must_vacate_cache` says so (R-80). It also drops or recomputes that
  claim's `ds_combined_beliefs` / `ds_bayesian_divergence` rows.
  * **R-80 vacates only a cache that could have folded the input** (migration 415, backlog
    d96bf019). A cache is vacated when the claim has inputs, none of them is admissible, and the
    cache **could have folded** one of them. Two times decide "could have folded":
    * `claims.belief_folded_at`, when the cache was last written. A row trigger stamps it on
      every write that changes `belief`, `plausibility` or `pignistic_prob`, whoever writes, and
      nulls it on a clear. A write of the same values moves nothing.
    * `mass_functions.first_stored_at`, when the row's key was first stored. The BBA upsert never
      touches it, and it only moves earlier. `created_at` cannot serve: the upsert resets it on
      every in-place rewrite.

    An input could have been folded iff `belief_folded_at IS NULL OR first_stored_at <=
    belief_folded_at`. The check is `DerivationScopeRepository::cache_could_have_folded`, and
    every vacate path asks it: `must_vacate_cache` (claim-wide), the widening acts' owner-frame
    gate, and the atom cache's AEF fold.
    * **Why times, and why no narrowing event.** A narrowing after the fold (of the edge, the
      edge's source claim, the BBA or its evidence) changes neither time, so a cache that folded
      an input which later becomes inadmissible **is still vacated**: R-80's original guarantee.
      Only an input first stored after the cache was written no longer vacates it. Such an input
      cannot be in the value. Before 415, the next claim-wide recompute replaced a legitimate value
      with Bel 0 / Pl 1. That told the claim's readers that a hidden input had just been wired.
    * **The same rule on the other paths.** The retraction cascade's unbacked arm, the factor
      backfill's clear and the supersede preview treat rows the cache could not have folded as
      absent (`derivation_scope::inputs_hidden_from_cache`). A claim whose folded admissible input
      is withdrawn therefore ends exactly as it would without the later hidden one. When the
      factor backfill replaces an edge's rows with their successor, the successor carries over the
      earliest `first_stored_at`.
    * **Backfill.** 415 adds both columns with the default `now()` (catalog-only). Every existing
      cache and every existing BBA reads the same migration time, so every existing input behaves
      exactly as before. Caches already blanked under the old rule are not repaired; that is an
      operator data step.
    * **What it leaves.**
      * An input deleted outside the rewiring paths is not compared.
      * An inadmissible input stored before a later change of the cache (a fold of other
        admissible inputs, a BP apply, a restore) is read as foldable from then on, because the
        marker moves past it. That errs toward vacating. Telling "existed at fold time" from
        "was admissible at fold time" would need admissibility history.
  * The combination runs in Rust, so this is a step in the repository call that wraps the
    definer. It is not part of the definer body: 114 records why a definer takes cache values
    from the caller rather than computing them.
  * The act is not reported done until the recompute has committed, in the same transaction.
  * **The claims downstream.** The BBAs a moved claim's outgoing edges give other claims are
    derived from its cache, so the act derives them anew from the recomputed value and refolds
    the claims that hold them, down the chain
    (`retraction_cascade.rs::cascade_after_widening`):
    * Each edge is emptied and re-derived at most once, over claims found and locked before the
      act writes. That is how a cycle ends.
    * A claim downstream that the caller cannot write or read, another member's public claim
      included, or one past the first 100, keeps its BBA and its cache as they were. The
      maintenance replay (`replay_deferred_cascades`) finishes it, and deletes or rewrites the
      stored scoped folds of the claims downstream. It finds the act by its audit row, however
      old, from `admin_cascade.rs::WIDENING_ACTS_FROM` (2026-12-17) on; an earlier act is
      historical and is not followed up. Until then `--report-only` counts the act in `unwalked`.
    * The replay takes up to 2,000 claims of an act per run and goes on in the next run. It
      answers the act once a whole walk, begun after every client transaction that could still
      commit a BBA derived from an earlier value had ended, changed nothing. An act that waits for
      such a transaction is counted in `waiting` too (`docs/tenancy.md`, the replay).
    * A claim that feeds a moved one may itself have been moved by an act whose replay is still
      to come. The act derives what that claim gives anew as well
      (`epigraph_unfollowed_feeders`, migration 555), so the moved claim's new readers see a
      number that counts it as it shows now.
    * The act's answer does not mention claims downstream.
* **Residual: raw BBA rows.** A `mass_functions` row keyed on a pinned evidence row follows the
  claim, so the team reads its masses but not the hidden evidence text. Hiding is per evidence
  row, so this residual already exists for every pin. The preview counts these rows
  (`bba_on_pinned_evidence`) so the caller sees it.

### 4.7 Audit

* **One `security_events` row per applied batch**, with a reserved prefix `share.`. Like 117's
  `cascade.` and 207's `bug_report.`, the prefix is enforced by a RESTRICTIVE INSERT policy, so
  that only the definers can write it.
* **Event types:**
  * `share.claims_shared`, `share.workflow_shared`, `share.selection_shared`, `share.moved`,
    `share.publicized`, `share.reversed`;
  * plus 206's existing `claim.shared_with_team` and `claim.publicized`, kept for the one-shot
    tools, and 396's `claim.narrowed`. Since 396 all three are written by the definers only (a
    RESTRICTIVE INSERT policy), because the first two open a person's undo window.
* **`details`:**
  * `plan_id`, `plan_digest`, `batch`, `from_group_id`, `to_group_id`, `reason`;
  * counts per dependent class: moved, held, `evidence_kept_private`, `edges_rewritten`,
    `boundary_cut`;
  * `readers_losing`, `session_user`, `migration`.
* **No ids beyond the roots.** The manifest (4.8) holds the per-row before-images; the audit row
  points at it.

### 4.8 Dry run, manifest and undo

* **Preview** is a definer call that resolves the unit, freezes the items into `share_plan_items`
  and returns:
  * the classification;
  * the dependent counts per table, from section 4.6;
  * the boundary report (3.3);
  * `readers_losing`;
  * a `plan_digest`: BLAKE3 over the sorted `(kind, id)`, as in 080.
* Preview writes only the plan, never content.
* **Apply** echoes the digest, re-classifies under lock, and refuses (`SHR04`) if anything
  changed.
* **Every MCP and REST surface previews by default.** `apply` is a separate call naming the
  plan.
* **The manifest.** The CLI's JSONL manifest is the model. App callers have no filesystem, so the
  manifest lives in the database: `share_plan_rows`, ENABLE+FORCE, readable by the plan's actor
  and the admins of either group.
  * It stores the **before-image** of every row the act touched:
    `(table, pk, owner_group_id, visibility, co_owner_group_id, writer_owned, pinned)`.
  * Rows that arm (d) moved are captured too, by diffing the dependent tables inside the same
    transaction (the census that `operator/reown.rs` takes with `pg_stat_xact_user_tables`).
  * The `security_events` details are **not** enough for this: they do not record the
    before-state of pinned, writer-owned or co-owned rows.
* **Undo** (`share_undo` in the app, `reown-reverse` on maintenance) replays the before-images newest-first, compare-and-swap
  per row: a row whose current tuple is not the plan's after-image is **held**, exactly as in
  `reown-reverse`.
* **Every undo is a narrowing.** It removes the team's audience (share, move) or the public's
  (publicize). It therefore has exactly two paths.
* **The app path, inside the window (R3, R7, R8).**
  * The window defaults to 48 h from the act's audit row and is configurable in
    `share_settings.undo_window`.
  * Inside it, the human who holds the act's authority may undo it from the app:
    * for a publicize, a human live admin of the owning group;
    * for a share or a move, a human live admin of the source group (the home group, or team
      A).
  * The act is the definer `epigraph_share_undo(plan_id, reason)`, owned by
    `epigraph_maintenance` like 206's acts. It decides the window in its body, against the audit
    row's `created_at` and the settings row, both read live. Outside the window it refuses with
    `SHR12 window closed: maintenance only`.
  * **R8, all or nothing.** The body first looks for a row attached since the act, to any item
    of the plan, by a principal outside the **original audience**. The original audience is the
    readers of the owning group before the act. Attached rows are:
    * evidence, BBAs and traces stamped by arm (c);
    * outsiders' writer-owned evidence, BBAs and traces (114);
    * challenges (168);
    * edges, including D8 writer-owned edges (120), whose writer is outside the audience.

    If there is even one, the undo **refuses the whole act** with `SHR13 built on: maintenance
    only` and names every blocking row (table, id, writer, `created_at`). Nothing is changed.
    In the operator's words: "Once the conversation starts, your public contribution to the
    conversation is irrevocable."
  * Otherwise the undo replays the manifest's before-images, compare-and-swap per row. A
    publicized claim goes back to `('group', owner)`: arm (d) re-meets the incident edges and
    `claims_audience_narrowed` bumps the narrowing epoch (section 6.1). A shared claim goes
    back to the home group, or to team A.
  * Events and webhooks already delivered during the window cannot be recalled (section 6.4).
    The response says so.
* **The maintenance path: after the window, or after an R8 refusal.**
  * `epigraph-operator reown-reverse` gains a dispatch for `share_plan` manifests read from the
    database. For a publicize this is in effect today's `restrict-claims
    --allow-non-world-owner`.
  * **R4: attached claims stay in the team.** A claim is "attached" if, since the act, a
    principal other than the plan's actor added any row stamped with the claim's new owner (or
    a public row, for a publicize). Such a claim is not reverted. It keeps its tenancy, its
    derived rows and its edges, and is listed as `kept_attached`.
  * Only claims nobody attached anything to are restored to their before-images. The hull and
    workflow rules still apply. A kept claim keeps its hull members with it, so no `supersedes`
    or lineage reference dangles.
  * An operator who means to reverse a built-on claim anyway does it as a separate, explicit
    narrowing (`regroup-claims`, `restrict-claims`), under that verb's own ruling and reason.

## 5. Surfaces

The same rules apply on all three surfaces:
* **Preview first.** A dry run is the default, and nothing is written without a second call
  that names the plan and echoes its digest.
* **One code path.** Every surface calls the same repository wrapper, which calls the same
  definer. No SQL is duplicated between routes and tools (repository rule).
* **Stamped as the caller.** Every surface runs on the caller's own stamped transaction:
  `begin_author_stamped_tx` for MCP, `AppState::write_as` for REST.

### 5.1 MCP (kernel tools: `server.rs` `#[tool_router]` and `scope_map.rs`)

| tool | arguments | scope | notes |
|---|---|---|---|
| `share_preview` | `unit: {claims: [..]} \| {workflow: name} \| {selection: ..} \| {root: {table, id}}`, `to_group_id`, `act: share\|move\|publicize`, `hull?` | `claims:write` | returns `plan_id`, `plan_digest`, the classification, dependent counts, the boundary report and `readers_losing`; writes only the plan. A non-human caller gets `refused_not_human` (R1). |
| `share_apply` | `plan_id`, `plan_digest`, `reason` | `claims:write` | human only (R1); applies batch by batch; resumable by calling it again; refuses `readers_losing > 0` with `SHR11` (R2) |
| `share_status` | `plan_id` | `claims:read` | the plan's state, cursor and per-batch outcomes; readable by the actor and by admins of either group |
| `share_undo` | `plan_id`, `reason` | `claims:write` | Undoes a share, move or publicize inside the window (R3, R7). Callable by a human live admin of the source group (share, move) or of the owning group (publicize). Outside the window it answers `SHR12 window closed: maintenance only`. If anyone outside the original audience has built on the plan, it answers `SHR13 built on: maintenance only` and lists the blocking rows (R8). All or nothing. |
| `share_claims_with_team`, `publicize_claims` (206) | as built, plus `dry_run: bool`, **default true** since P1, and for share `hull: bool`, default true | `claims:write` | human only since P1 (R1); the answer names the `undo` call and any revisions left behind; kept for one-shot use of up to 500 ids; internally a one-batch plan, so each gets the windowed undo too |
| `narrow_claims` (396, built) | `claim_ids`, `to: group\|private`, and `reason` (the act) or `dry_run: true` (a rehearsal) | `claims:write` | a person's own claims when `readers_losing = 0`, or any claim inside the undo window of the caller's own act on it, else `SHR11` / `SHR13`; taking back a share or publicize needs the person's own sign-in, as the act does (section 4.5) |

Past the window, or after an R8 refusal, an undo is maintenance-only (section 5.3).

### 5.2 REST

| route | maps to |
|---|---|
| `POST /api/v1/shares/preview` | `share_preview` |
| `POST /api/v1/shares/{plan_id}/apply` | `share_apply` |
| `GET /api/v1/shares/{plan_id}` | `share_status` |
| `POST /api/v1/shares/{plan_id}/undo` | `share_undo` |
| `POST /api/v1/claims/share-with-team`, `POST /api/v1/claims/publicize` (206) | unchanged, plus `?dry_run=` |
| `POST /api/v1/claims/narrow` (396, built) | `narrow_claims` |

* Refusals map as in 206: input → 400, authority → 403, state (held, digest mismatch,
  `VIS04` / `SHR04`) → 409.
* A plan or claim the caller cannot read answers 404, exactly as a missing one.

### 5.3 Operator CLI (`epigraph-operator`, maintenance DSN)

* **New verbs:**
  * `share-claims`, `share-workflow`, `share-selection`, `publicize`;
  * `--plan <id>`, which applies a plan an app user previewed. This lets the operator apply on
    the user's behalf, with `--operator` named as the actor and the plan's digest checked.
* **Conventions, as for every verb:**
  * dry run unless `--apply`;
  * `--ruling` and `--reason` required to apply;
  * exit codes 0, 1, 2, 3;
  * a JSONL manifest opened `create_new` and fsynced before the write.
* **`reown-reverse`** gains a dispatch for `share_plan` manifests, which it reads from the
  database by plan id. It is the only undo once the window has closed (R3, R7), or once the
  app undo has refused because others have built on the plan (R8). It keeps attached claims in
  place (R4).
* **Existing verbs stay** as the maintenance-side tools for the same moves:
  * `regroup-claims` for team → team;
  * `reown-workflows` for workflows;
  * `restrict-claims` for public → group.

  P7 checks that the CLI and app paths hold on the same classes. A test runs both previews on
  one fixture and compares the hold sets.

## 6. Interactions

### 6.1 The narrowing epoch the Atlas layout checks (197, 452)

* **How it works.** The layout is built only from public current claims and public in-force
  edges. `epigraph_readable_set_narrowed` bumps `narrowed_n` on the public row of the kernel
  table `readable_set_epochs` in the same transaction as any `claims` or `edges` UPDATE that
  takes a row from `'public'` to non-public, and a run is served only while its recorded
  `visibility_epoch` equals `narrowed_n`.
* **Share and move** never touch a public row, so there is no effect.
* **Publicize** only widens. The layout simply lacks the new claims until the next
  `atlas_layout` run. That is stale, but nothing leaks. Open question 15 asks whether apply
  should queue a rebuild.
* **Undo of a publicize** (the app window, or `reown-reverse`) narrows, so the trigger fires and the layout stops being served until
  a rebuild. The trigger keys on the `visibility` change itself, not on any caller, so a
  maintenance replay is covered. A test pins this (7.2).

### 6.2 Embeddings, recall, clusters and caches

* **Embeddings and ANN indexes.** These are `claims.embedding` with `idx_claims_embedding_hnsw`,
  plus `embedding_3072`. Vectors do not depend on tenancy, and every search filters at query
  time (`ClaimRepository::search_by_embedding_scoped`, `/* {VISIBILITY:c} */`), so a share
  needs no refresh.
* **`recall_events`.** These rows are keyed on the principal. Ids a querier was once shown stay
  in its own rows after an undo. They carry ids, not content, and the reads of those ids are
  filtered.
* **In-process caches:**
  * `crates/epigraph-embeddings/src/cache.rs::EmbeddingCache` is keyed on text.
  * Memberships are read live: the bearer middleware notes "No cache", and 206 calls
    `epigraph_live_memberships`.
  * The Explorer's `services/explorer/src/ttl.rs::ResponseCache` is keyed per session, with
    `OVERVIEW_TTL` and `LANDING_CACHE_TTL` of 60 s and `ATLAS_LAYOUT_TTL` of 30 s. After an
    **undo**, which narrows, a session can keep seeing the cached aggregates as they stood
    before it for up to 60 s: theme and community counts and labels, the landing statistics
    and the Atlas layout's regions. A claim's own page is not cached, so the withdrawn claims'
    content is not served from cache. The undo surface states this bound in its response. The
    bound is accepted (backlog `fb349198`): no process-wide generation counter keys the cache,
    so the staleness lasts up to 60 s for the overviews
    (`services/explorer/src/bff/graph.rs::OVERVIEW_TTL`,
    `services/explorer/src/pages/core.rs::LANDING_CACHE_TTL`) and up to 30 s for the Atlas
    layout (`services/explorer/src/bff/atlas.rs::ATLAS_LAYOUT_TTL`).
* **Clusters and themes.**
  * `graph_clusters`, `cluster_edges`, `graph_neighborhoods`, `neighborhood_edges`,
    `cluster_labels` and `claim_themes` (centroid, label, `claim_count`) are corpus-wide
    aggregates. They are built without a visibility filter
    (`crates/epigraph-jobs/src/cluster_graph/runner.rs::run_clustering`, the theme scripts).
  * A share changes none of that residual, which is registered in 069 for `claim_themes`.
  * The membership rows (`claim_cluster_membership`, `claim_neighborhood_membership`) follow the
    claim.
  * Region labels in the Atlas come from `claim_themes.label`, which samples members with no
    visibility predicate. This is an existing residual, not changed here.
* **The DS cache** is the one structure that a share makes wrong. See section 4.6.

### 6.3 Federation (episcience)

* **How the gateway works.** `crates/epigraph-mcp/src/federation/` mounts episcience over
  loopback TCP. `client.rs::invoke_once` forwards the caller's own bearer for each call, so the
  downstream sees the real principal.
* **What episcience does with it** (not verifiable from this repository, whose episcience
  checkout is absent):
  * `docs/superpowers/specs/2026-09-26-episcience-operator-authority-design.md` records that
    episcience is pinned to a pre-tenancy revision, with no `ScopedPool` and no `Viewer`;
  * `add_observation` inserts claims undeclared;
  * episcience keeps syntheses in its own schema, outside epigraph's RLS and propagation.
* **Consequences:**
  * A share or publicize changes nothing on the episcience side.
  * An episcience synthesis that already quoted a private claim keeps the quote.
  * Synthesis nodes in `edges` contribute `'public'` to the meet (`epigraph_node_tenancy`
    returns public/world for any type other than claim or evidence), so an `edges` row between
    a synthesis and a moved claim takes the claim's tenancy, which is correct.
* **What this spec requires.** The share tools are **not** exported through federation, and an
  episcience tool cannot call them: they are epigraph-native, under `claims:write`, and
  `server.rs::enforce_federated_scope` already refuses delegated run tokens. The preview names
  any `edges` row from a synthesis node to an item, so the operator sees the episcience
  dependency.
* **No cross-instance publishing.** No code ships public claims to another epigraph instance,
  so "public" here means public on this instance only.

### 6.4 Events and webhooks

* **No event today.** `events` carries ids and numbers, not content, and 206 writes no `events`
  row, only `security_events`.
* **Filtering is already live.** Readers filter events against current visibility
  (`routes/events.rs::list_events`, which drops an event whose payload names a hidden claim via
  `EventRepository::list_query` and, since migration 538, the row policy of `events`), and so does webhook delivery
  (`routes/webhooks.rs::deliver_event`, against the subscriber's viewer). After a share, older
  events about the claim therefore become listable by the team. That is correct, because the
  team can now read the claim.
* **After an undo,** webhooks already delivered cannot be recalled. This is the same residual
  privatization has.
* **What the spec adds:** one `events` row per applied batch, `share.applied`, with `{plan_id,
  to_group_id, root_count}` and no claim ids. A subscriber who can read the plan can then fetch
  the items, and nobody else learns which claims moved. Open question 11 asks whether to fan
  out per claim instead.

## 7. Phasing and tests

### 7.1 Phases

Each phase is one PR, base `main`, with its own migration where noted, a
`docs/runbooks/<n>-undo.sql` (the 206 pattern, with a catalog round-trip test), and the
registrations listed after the table.

| phase | content | migration |
|---|---|---|
| **P1: claim-set hardening** | **R1's human-only gate on both 206 acts** (`refused_not_human`; drop share's author arm; the target writable by own membership); **recompute or vacate the DS cache of every moved claim (the leak in 4.6)**; `preview` mode on the two 206 acts (classification and dependent counts, no write); re-meet of evidence-endpoint edges in share and publicize; `harvester_sources` follow; `shared-fragment` hold; the lineage hull, on by default with an opt-out (R9); the missing HTTP test for `share-with-team` | yes: `CREATE OR REPLACE` of the 206 definers with a new signature, keeping the old one as a wrapper |
| **P2: share plans and the windowed undo** | `share_plans`, `share_plan_items`, `share_plan_rows` (FORCE RLS); `share_settings` (maintenance-written, `undo_window` default 48 h); definers `epigraph_share_preview`, `epigraph_share_apply`, `epigraph_share_undo` (R3, R7; refuses all or nothing with `SHR13` when built on, R8); the `share.` prefix policy; MCP and REST surfaces; claim-set unit on plans; boundary edges included at the most restrictive meet (R5) | yes |
| **P3: workflow unit** | every generation, level 0–2 claims, siblings, plan edges; catch-up; the exclusive atoms (question 8); undo: built, 524 (section 3.2); publicizing a workflow: built, 568 (section 3.2) | yes (definers) |
| **P4: subgraph selection** | the selection grammar, evaluated on the caller's connection, frozen; boundary report (edges included per R5) | yes (one STABLE invoker function; no new table) |
| **P5: move team → team** | human admin of the source who writes the target (R1, R2); `readers_losing` computed and any narrowing refused with `SHR11` (R2, R6); the windowed undo of a move (R7, R8); the app counterpart of `regroup-claims`, with the same holds | yes (definer) |
| **P6: generic registry and ratchet** | `tenancy_share_registry`, seeded from section 2; the catalog ratchet; registries and `harvester_sources` as roots | yes |
| **P7: operator CLI parity** | `epigraph-operator share-{claims,workflow,selection}`, `publicize-*`, dry run by default, `--apply`, JSONL manifest; `reown-reverse` dispatches `share_plan` manifests: the undo after the window (R3, R7) or after an R8 refusal, keeping attached claims (R4) | no |

**Order:** P1 first, then P2, which every later phase builds on. P3, P4 and P5 are independent
of each other. P6 can land any time after P2. P7 can land after P2.

**Every phase that adds a definer or a CLI verb also updates:**
* `definer_search_path_ratchet.rs` (pinned `pg_catalog, pg_temp`, no temporary relation);
* `tenancy_backfill.rs::DEFERRED_DEFINER_FUNCTIONS` (an owner that does not bypass makes the
  guard fail open);
* `elevation_arms_census.rs`;
* `maintenance_surface_register.rs`;
* `scope_map.rs` (`claims:write` for the acts, including `share_undo`).

### 7.2 Test strategy

Adversarial, in the "council of critics" sense: every test must be able to fail on a plausible
wrong implementation. A test that only round-trips a happy path does not count.

1. **Run as the app role.** Every behavioural test runs on
   `ScopedPool::connect_downgraded_for_tests(.., "epigraph_app")`. CI's default connection is a
   BYPASSRLS superuser, so a leak is invisible on it (077's header records the same trap for
   `frames`).
2. **A leak test per dependent table.**
   * Fixture: a claim in the home group, with one row in **each** table of 2.1 rows 2–22 that
     can hang off a claim, one pinned evidence row, one writer-owned row, one outsider
     challenge, and one boundary edge of each class in 3.3.
   * After each act (share, move, publicize, and each undo), three principals read every table:
     a teammate, a non-member, and a member of the source group who is not in the team.
   * Expected readable sets are written out **per table**. They are not derived from the code
     under test.
   * One test per (act × table) pair, generated from the registry, so a table added later gets
     its test or fails the ratchet.
3. **Existence oracles.**
   * For each surface, an unreadable id must answer exactly as a missing id: same outcome,
     same HTTP status, same error text.
   * A shared successor of a private predecessor must not resolve `supersedes`, unless the hull
     moved the predecessor.
   * A teammate must not learn that a co-owned boundary edge exists, through
     `get_neighborhood`, `traverse`, counts, or `alternative_set`.
4. **Ratchets.**
   * Catalog-driven, in `tenancy_coverage.rs`'s pattern: every relation with `owner_group_id`
     or a group-keyed policy has a `tenancy_share_registry` row.
   * Every `root` has a `unit_resolver` that exists.
   * The `derived text[]` literal in `epigraph_propagate_tenancy` (read with
     `operator/tables.rs::parse_derived_array`) equals the registry's `follows_claim` set.
5. **Concurrency.**
   * A privileged session changes an owner and holds the transaction. The act waits, decides on
     the committed state, and either refuses or raises `VIS04`/`SHR04`. Nothing is partly
     written.
   * The same test runs for apply against a plan whose items changed after preview (a digest
     mismatch).
6. **Definer hardening.** The 206 temp-table planting test, repeated for every new definer.
   * The planted relations and triggers must not run.
   * The `search_path` write window must be closed again on every exit path, including the
     refusal path.
7. **Undo.**
   * A `share_undo` of a share, a move and a publicize, each inside the window with nothing
     built on it, returns every touched row to its exact before-image: byte-equal tuples,
     including `co_owner_group_id`, `writer_owned` and pins.
   * **R3/R7 window.** At window + 1 s each act's undo answers `SHR12` and changes nothing. The
     test shrinks `share_settings.undo_window` and does not sleep. Changing the settings row on
     the app role is refused. A writer (not admin) of the source group is refused, and so is an
     operated agent of the admin (R1).
   * **R8 all or nothing.** Fixture: a 50-claim plan, where one principal outside the original
     audience attaches one row to one claim inside the window. Run it once for each attachment
     kind: an evidence row, a BBA, a trace, a challenge, a D8 edge, and (for a share) a
     teammate's arm (c) row. Each time the undo answers `SHR13`, names exactly that row, and
     changes **none** of the 50 claims. The test fails on a partial revert. A row attached by a
     member of the original audience does not block.
   * **R4 on the maintenance path.** After the window, `reown-reverse` keeps the built-on
     claim in place with its attached row readable to its writer, reports it `kept_attached`
     with its hull members, and restores the other 49.
   * A row changed by a third party is held, not overwritten.
   * Reversing twice changes nothing.
8. **Workflow-specific.**
   * After a share, a teammate's `add_step` on the lineage succeeds and `find_workflow` resolves
     the true head.
   * No unit offers a head-only share (R10). A generation left behind in the source group (one
     ingested after the share and not yet caught up) still makes the teammate's write refused
     by 202, not silently forked.
9. **DS cache.**
   * Fixture: a claim in the home group whose cached belief folds three things: a pinned
     evidence BBA, an edge-factor BBA from a home-private source, and a public source.
   * After a publicize, the anonymous reader's `belief` must equal the value recomputed from the
     public source alone. After a share, the teammate's must equal the value from the sources
     admissible in the team.
   * The test asserts the numbers, not the fact that a recompute ran. Against 206 as built, it
     fails.
10. **Atlas.** Undoing a publicize bumps the public row's `readable_set_epochs.narrowed_n` exactly once per transaction, and
   a pre-undo run is no longer served.
11. **Sealed.** Each sealed class in 4.4 is held. A direct app-role UPDATE is still refused by 074
    and 115.
12. **R1, the human gate.** On every act (share, move, publicize, undo, and the 206 tools
    after P1), each of these callers is refused with `refused_not_human` and changes nothing:
    * an operated epiclaw agent whose human is an admin of every group involved;
    * a stdio agent with an operator link;
    * an agent that itself holds an admin membership;
    * a human's delegated run token.

    The same human, calling directly, succeeds. The fixture gives the agent every membership,
    so the test fails if any membership arm, rather than the human test, admits it.
13. **R2, narrowing refused in the app.** A move from A to B, where one reader of A is not in B,
    answers `SHR11` with nothing written (R6). Adding that reader to B makes the same plan
    apply. A private → team share is not refused for the sharer's own agents (question 20).
14. **R5, boundary edges.** For each class in 3.3, the edge is in the plan's items and manifest
    after apply. Its tuple equals the most restrictive meet, and it is read by exactly the
    principals in both endpoint groups. This covers a teammate who is not in the home group, a
    home member who is not in the team, and a principal in both. A test also asserts that no
    act ever sets a boundary edge `public`.

## 8. Open questions for the operator

Questions 1–4, 6 and 17–19 were ruled on 2026-11-12, and 5 and 7 on 2026-11-30 (section 0.1).
Question 10 is moot since migration 354. They keep their numbers so that earlier references stay
valid. The 2026-11-30 ruling (backlog
d622d4af) left the rest to be ruled with the phase that needs each one; that phase is named after
each open question below.

1. *Resolved by R1:* every act needs the human.
2. *Resolved by R2:* team → team is allowed in the app; narrowing is maintenance-only.
3. *Resolved by R3:* app undo within a configurable window, default 48 h; maintenance-only
   after it.
4. *Resolved by R4:* on the maintenance undo, attached rows and their claims stay in the team.
5. *Resolved by R9:* the lineage hull is included by default; the caller may opt out.
6. *Resolved by R5:* included, at the most restrictive meet of the endpoints.
7. *Resolved by R10:* a workflow share always takes every generation; no head-only share.
8. **Level-3 atoms** that only this plan references and that are private in the source group:
   move them with the plan, or hold? *Ruled with P3* (the workflow unit, whose row in 7.1 names
   the exclusive atoms). **Decided 2026-12-27: they follow the plan.**
9. **Papers.** Should sharing or publicizing claims from an ingested document be refused until
   `papers` has tenancy (papers-tenancy-followup option 2)? Or should the existing residual be
   accepted and named in the preview? *Ruled with the papers tenancy work* (backlog 34864fb5;
   [papers-tenancy-followup.md](papers-tenancy-followup.md)).
10. *Moot since migration 354:* `harvester_sources` with mixed fragments (hold the whole share, or
    move the claims and leave the source behind, reported?) no longer arises, because 354 drops
    the harvester tables (see the note at the top of this spec).
11. **Webhook fan-out.** Should a share emit an event that newly admitted subscribers receive?
    (See section 6.4.) *Ruled with P2.*
12. **Size.** Keep 500 roots per batch? Is there a cap on a whole plan (privatization's are
    unbounded but cursor-driven)? *Ruled with P2.*
13. **Large publicizes.** D-V2 says there is no second approver. Should that still hold above a
    size threshold (privatization's four-eyes applies only to narrowing)? *Ruled with P2.*
14. **Group-owned registry rows** (`frames`, `contexts`, `perspectives`, `communities`). Should
    they be shareable roots, or only ever instance-wide? *Ruled with P6* (the generic registry,
    whose row in 7.1 names registries as roots).
15. **Atlas after a publicize.** `atlas_layout` is a manual operator binary with no schedule.
    Should apply queue a rebuild, or should the layout stay stale until the next manual run?
    *Ruled with P2.*
16. **The DS cache fix for claims already shared or publicized under 206.** Should P1 include a
    one-off recompute of every claim named in a `claim.publicized` or `claim.shared_with_team`
    row, run on the maintenance connection? *Ruled with P1*, the phase it names (tracked as
    backlog 8ada90ac).
17. *Resolved by R6:* a move that any source reader cannot follow is a narrowing; the app
    refuses it.
18. *Resolved by R7:* the undo window also covers shares (and moves).
19. *Resolved by R8:* the in-window undo refuses all or nothing once anyone outside the
    original audience has built on the item.
20. **The human's own agents as readers.** When a human shares out of their personal group,
    should their own role-attached agents, which read that group, count as readers lost (and so
    make the app refuse under R2), or be treated as part of the human? *Resolved by R11:* part of
    the human. They do not count: `epigraph_share_readers_losing`'s one exclusion (migration
    455).

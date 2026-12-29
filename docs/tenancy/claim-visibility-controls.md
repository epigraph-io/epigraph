# Claim visibility controls: team by default, private and public on request, publish later

Status: built, 2026-11-05. Branch `feat/claim-visibility-controls`. Owner decisions D-V1..D-V5 are
recorded at the end (section 6), and the build follows them. Migration 206; `epigraph-db`
`repos/claim_visibility.rs`; MCP `tools/visibility.rs`; HTTP `routes/claim_visibility.rs`.
Extended 2026-11-12 by migration 209 (section 7): an agent's default can be **private**, and a
live human operator can set the default of an agent it operates.

## 1. Problem

Every caller-facing claim write lands `('public', <author's personal group>)`:

* MCP `submit_claim`, `memorize`, `batch_submit_claims` reach
  `claim_helper::create_claim_idempotent`, which calls
  `ClaimRepository::default_decl_for_author`.
* MCP `ingest_document*` resolves the same declaration in `tools/ingestion.rs`.
* REST `POST /api/v1/submit` (`routes/submit.rs`) and `POST /api/v1/claims`
  (`routes/claims.rs`) do the same. `/claims` had an encrypted create tier (`privacy_tier` +
  `group_id`); it is retired (backlog 900c2cb0), and `privacy_tier: "fully_private"` is refused
  with 400.

The owner wants agents and API callers to write to their **team** by default, with `private`
and `public` as explicit options. Owners must also be able to **publish** team work later.
Today no user-facing path can widen `group` → `public`. Migration 074's
`claims_block_widening` refuses it unless `epigraph.allow_declassify = 'yes'`. Only the
privatization revert and the operator CLI `restrict --reverse` set that GUC, and both run on
maintenance connections. Under D9 no request-serving process holds a maintenance connection.

## 2. Vocabulary

`Visibility` stays `Public | Group`. The three user-facing choices map onto
`(visibility, owner_group_id)`:

| choice    | visibility | owner_group_id                                                         |
|-----------|------------|------------------------------------------------------------------------|
| `team`    | `group`    | a team group the author writes (named by `group_id`, or the default)   |
| `private` | `group`    | the author's **home group**: its own personal group, or for an operated agent its operator's personal group (what `default_decl_for_author` resolves today) |
| `public`  | `public`   | the home group (today's behaviour, unchanged)                          |

A **team group** is an active group of kind `team` or `community` that the author may write:
the author holds a live `writer`/`admin` membership itself, or its live human does (D-V3). This
is migration 206's `epigraph_writable_teams(agent)`, and its `via` column says which. Role-derived
memberships (165/179) count. Personal, world and seed groups never do, so the home group is never
a team.

## 3. Part A: write-time visibility

### 3.1 Surface

New optional parameters on every caller-facing claim writer:

* `visibility`: `"team" | "private" | "public"`, optional.
* `group_id`: uuid, optional. Only meaningful with `team` (or with `visibility` omitted, when it
  implies `team`). Combining it with `private` or `public` is refused (`invalid_params` / 400).

Added to:

* MCP `submit_claim`, `memorize`, and `batch_submit_claims`. For the batch it is per entry:
  `tests/batch_submit_claims_parity.rs` requires an entry to accept every `submit_claim` field.
* MCP `ingest_document`, `ingest_document_inline` and `ingest_document_spine`. The setting applies
  to every claim the ingest creates, with their evidence, traces and `asserts` edges. Claims it
  converges onto keep their own tenancy.

  **An ingest's visibility scopes its claims and, since migration 246, its paper.** The
  `papers` row (title, DOI or synthesized document key, journal) carries the ingest's tenancy
  under FORCEd row security, and `epigraph_node_tenancy` meets a paper endpoint with that row,
  so for a `team` or `private` ingest:

  * the paper row is readable only by the group, and another group's private ingest of the
    same document writes its own row (one row per document per scope; every public ingest of
    a document still shares its one public row);
  * the `authored` edges from the author agents to the paper, the paper's `processed_by` stamp
    (what `check_already_ingested` reports) and its `asserts` edges, including those onto
    already-public claims it converged onto, are the group's edges;
  * outside the group, `check_already_ingested`, `query_paper` and `GET /api/v1/papers` answer
    as for an unknown document.

  Still world-readable whatever `visibility` says (backlog 34864fb5, follow-ups):

  * the author agents themselves (`agents` rows named after the paper's authors): an author's
    NAME stays readable. Which document it wrote does not (the `authored` edge onto a group
    paper is the group's), but an author's `asserts` attribution edge onto an already-public
    claim the ingest converges onto is public (both endpoints are), so `get_neighborhood` or
    `traverse` from that claim ties the name to it. Do not ingest a document whose author list
    is itself confidential;
  * the `doi:<doi>` label a non-public ingest adds to a converged public claim it may write.

  Publicizing or sharing the claims takes the paper row along once none of its claims stays behind
  (migration 406), and the author records of what moved (migration 476). The rules and what
  remains are in [papers-tenancy-followup.md](papers-tenancy-followup.md).

  **A non-public ingest's claim ids are scope-derived** (backlog 8f56a641; the scheme is the
  module doc of `crates/epigraph-ingest/src/common/ids.rs`, "Scope-derived ids"). A `public`
  ingest keeps the global ids, byte for byte: atoms `uuid_v5(ATOM, blake3(text))`, so identical
  text converges across sources. A `team` or `private` ingest mixes the group that owns its
  rows (`owner_group_id`) into every atom id and stored hash, and appends `":" + owner_group_id`
  to every compound (thesis, section, paragraph) seed. So:

  * the same document ingested privately by two groups is two sets of claims. Before, the
    second group's ingest resolved every node to the first group's rows: on the application
    role it then failed outright, and on a path that bypasses row security it converged onto
    the first group's rows;
  * a non-public ingest writes its atoms by id and never looks a claim up by its text outside
    its own group's non-public rows, so it converges only onto its own group's ingest of the
    same text, or onto what that group's earlier ingest of the document recorded;
  * a client recomputing ids locally needs the owning group for a non-public ingest; a row
    whose `properties.id_scope` is `"owner_group"` has an id and `content_hash` that are not
    functions of its text alone. `verify_claim` re-derives such an atom's digest from its body
    and its current owner: `match` when they agree, `not_applicable` otherwise (a row shared
    with a team since keeps its first owner's digest, so a body change on it goes undetected);
  * publicizing a scoped claim keeps its scoped id. It is linked to a public twin with the same
    text by cross-source matching (the matcher's embedding neighbourhood), never by id
    convergence; the content-hash blocker does not pair them, because the stored hash is
    scope-derived too;
  * a group re-ingesting a document it ingested before ids were scope-derived keeps the global
    ids that ingest wrote, claim by claim, and writes no duplicate of them: first the ids the
    group's own paper row already asserts, then the group's own non-public rows holding one of
    the document's global ids or stored hashes, then (only when the document key's public paper
    row asserts one of the group's own non-public rows) the group's and the public rows that
    public row asserts. The last two cover an ingest from before migration 246: a document then
    had one paper row, which the migration made public, and an atom that ingest converged onto
    an existing public row is recorded only there. Another group's non-public row is never
    re-used; a node the earlier ingest resolved to one gets the group's own scoped claim;
  * workflow ingest still derives global ids; its adopter of the same scheme is backlog
    eb8ea9e5.
* The operator `ingest-document` CLI, as `--visibility` / `--group-id`, resolved for its acting
  agent (the `--agent-key` signer). Omitted, it is D-V1 like every other surface, so an operator
  ingest's claims land in that agent's team, else private, and are never public unless
  `--visibility public` says so (operator ruling, 2026-11-10: papers go to the ingester's team,
  not public). As above, that covers the claims, not the paper's own record. The CLI prints
  where the claims landed on stderr: the visibility, the owner group and, when the default fell
  back to private, D-V1's note.
  Its transaction runs on the maintenance login, stamped with the acting agent and the groups that
  agent writes. The stamp grants and refuses no row. It decides two things: whether the document's
  `labels` merge onto a claim it converges onto (that claim's owner group, as for `update_labels`;
  withheld ones are counted in `converged_claims_caller_labels_withheld`), and the edges' recorded
  writer, so an edge from a public evidence row or a world-owned claim to a public claim belongs to
  the agent's home group, not the world
  (docs/tenancy.md, "Who owns an edge between public nodes (120, 413, 482)"). An agent whose groups
  cannot be read is not stamped: labels are withheld and stderr says so (a `tenancy` warning, which
  the default log filter shows).
  `do_ingest_document` / `do_ingest_document_spine`, the core the tools and the CLI share, take the
  choice as a required argument and have no defaulted wrapper. A test harness that needs a public
  paper passes `VisibilityChoice::Public` explicitly.
* REST `POST /api/v1/submit`, as top-level `visibility` / `group_id` packet fields. They are
  **outside** `signable_bytes`: a routing choice of the authenticated caller, so existing
  signatures still verify. A team must also be writable by the caller's own stamp.
* REST `POST /api/v1/claims`. There `group_id` names the team. A `derived_from` claim with no visibility named stays **public**: its parent must be public, and
  `decompose_claims` posts its atoms that way. A non-public `derived_from` is refused as before.

`submit_claim`, `memorize`, the batch entries, `POST /submit` and `POST /claims` responses gain
`visibility` (`team` / `private` / `public`), `owner_group_id`, and `visibility_note`. The note is
set when a default was resolved in a way the caller should know about (D-V1), or when an existing
claim was returned (D-V4). Ingest responses are unchanged. The operator `ingest-document` CLI,
the one synchronous ingest caller, prints the resolved visibility, owner group and note on stderr
instead (`do_ingest_document_reporting`).

### 3.2 Resolution (one function, every surface)

`ClaimRepository::resolve_write_decl(conn, author, VisibilityChoice)` in `epigraph-db`.
`VisibilityChoice` (`Default | Team(Option<Uuid>) | Private | Public`) lives in
`epigraph-core::tenancy`, next to `TenancyDecl`, so `epigraph-api --no-default-features` still
builds. The function first calls `default_decl_for_author`, so every existing refusal (OPL01,
OPL02, `MembershipRevoked`) still fires first, in the same order. That yields the home group `H`.
`resolve_visibility_choice` then answers the rest with pure definer reads, which also run on an
unstamped connection. The document ingest calls it directly, because its `owner_decl` resolves
`H` read-only.

* `Public` → `TenancyDecl::public(H)`, byte for byte today's answer.
* `Private` → `TenancyDecl::group(H)`.
* `Team(Some(g))` → `g` must be one of `epigraph_writable_teams(author)`. Then the result is
  `TenancyDecl::group(g)`. Otherwise the call is refused (`Authority`) with nothing written. The
  refusal says a reader membership does not admit writes, and does not say whether `g` exists.
* `Team(None)` / `Default` → D-V1. The agent's own default team if it is still writable, else its
  live human's default team under the same condition (each checked on its own:
  `default_group_of`, then `human_default_group_of`), else the single writable team. An explicit
  `Team(None)` that finds no single team is refused (`Input`), because the caller asked for a
  team. `Default` falls back to private, with a note.
* `Default` only, since migration 209 (section 7): a **private default** is checked first. If the
  agent's own `default_private` is set, the write is `TenancyDecl::group(H)`. If the agent has no
  usable default team of its own and its live human's `default_private` is set, the same. Either
  beats the human's default team and the single-team fallback. The response carries a
  `visibility_note` that says the default was private.

Resolution runs **before** the author-stamped transaction opens. When the author writes the team
only through its human (`via = 'operator'`, D-V3), the result carries a `TeamWriteGrant`. Only
this function mints one. `claim_helper::begin_author_stamped_tx_for` then stamps the transaction
with `Viewer::with_team_write_grant`, which adds the team to the writable set and the read set.
The same widened viewer serves that one write's reads (the DS wiring, the read-backs). That way
077's `WITH CHECK` admits exactly what the claims trigger's writer scope
(`epigraph_require_writer_scope` → `epigraph_operator_writes_group`) already admits. No new GUC
and no new privilege.

### 3.3 Derived rows

These are unchanged and inherit from the claim. Evidence and reasoning traces get their tenancy
from 070 arm (c). The AUTHORED edge and every claim-to-claim edge take the endpoint meet
(070/072/120). An edge from a team claim to a public claim is therefore `('group', team)`.
Pinned evidence (110) is untouched.

`supersede_claim` keeps the original's tenancy (`TenancyDecl::inherited()`, as today). It takes
no `visibility` parameter: re-scoping a lineage is `publicize_claims` / `share_claims_with_team`
(below), not a side effect of a supersede.

`resolve_backlog_item` writes its resolution claim with the ORIGINAL's visibility: public stays
public, private stays private, and a team item gets a team resolution. A public item resolved
into a team would read as resolved to everyone, while only the team could read why.

### 3.4 Duplicates

`create_or_get` keys on `(content_hash, agent_id)`. A resubmission whose existing row has a
different tenancy from the one requested follows D-V4 (`ClaimRepository::write_tenancy_report`).
The novelty gate's "existing claim" answer reports no visibility. The dedup probes in
`tools/claims.rs` and `tools/memory.rs` are being changed by the "MCP dedup probes, raw-pool
writes and lint" session (worktree `fix/mcp-raw-pool-residuals`, uncommitted on 2026-11-05). This
branch does not touch those hunks. It resolves visibility just before them and threads the
declaration into `create_claim_idempotent`.

### 3.5 What does not change

These keep `default_decl_for_author` (public over the home group):

* the system-agent and registry writers: conventions; policies and challenges; hypothesis; and
  the CLI binaries other than the operator `ingest-document` CLI (section 3.1). (Workflow ingest
  was in this list. It now follows section 3.2: see 3.7);
* `TenancyDecl` and the `Visibility` vocabulary;
* the database's widening, sealed and owner-immutability guards.

### 3.6 What changes for existing callers

Measured by the legacy suites on 2026-11-05. Every caller that names no `visibility` now writes
team-or-private, where it used to write public:

* **A writer that is not a team member now writes PRIVATE.** A test or client that writes as one
  agent and reads the claim as another (or as the public viewer) must send `"visibility":
  "public"`. About 80 legacy test sites now do, in `epigraph-mcp` and `epigraph-api`.
* **`POST /api/v1/submit/packet` from a delegated host** (token principal ≠ packet author, e.g.
  epiclaw-host's service client writing for its recorder agent into the human's group HG). The
  packet now lands private in HG. Where the host holds a writer membership in HG this works
  as before, except that the row is private. Where it holds none and a deployment still carries
  the legacy `*_privacy` policies, the insert is **refused**: those policies admitted it only
  because it was public. Owner ruling (2026-11-05): keep the private default. The host must
  send `visibility` or get a membership before this deploys
  (`host_writer_packets_armed.rs` Q0 pins the refusal). The host's telemetry writes (its
  recorder and its mirror) name a team explicitly (`visibility: "team"` and a `group_id`) when
  the host is configured with a telemetry group.
* **Egress approvals from the host (amended 2026-11-30, backlog d1d7d0af).** This section used
  to say that the egress REVOKE has the same problem (an admin client's standing
  `claims:admin` token with no HG membership gets 404 on a private approval, R1), so an
  approval that must stay revocable that way had to be sent `public`. That no longer holds,
  and approvals are **not** sent `public`:
  * Since the host moved egress approval to a host-local approvals table, a `policy:network`
    approval claim is an **audit record only**. The host's approve command writes the local
    approval row first, and its egress proxy admits an endpoint from those rows alone, never
    from a claim. A failed audit-claim write does not undo the approval.
  * The approval claim names no `visibility` (it is not telemetry), so it lands on the
    default placement: **private in HG**. Where the host has no writer membership in HG and
    the deployment still carries the legacy `*_privacy` policies, the insert is refused (the
    bullet above) and no audit claim is written; the local approval stands.
  * **Revocation is host-local.** The host's revoke command (`/revokedomain`) revokes the local
    row, and the proxy drops the endpoint on its next refresh. The claim side is best effort:
    with the admin client, the host also removes `policy:active` from the audit claims, and
    keeps the claims as the record. A 404 there leaves the audit label stale. It does not
    leave egress open.
* The `ingest_git` / `ingest_literature` CLIs post to `/submit`, so they now default to
  team/private too.
* **The operator `ingest-document` CLI** now defaults to team/private for its acting agent, the
  `--agent-key` signer. Run with no `--agent-key`, that is the deterministic ingest-cli agent,
  which belongs to no team, so its papers' claims land private in that agent's own personal
  group, readable by no team member. The CLI says so on stderr (`... written PRIVATE (owner
  group <id>) ...` with D-V1's note), so an operator is not left to assume a team. To put a
  paper's claims in a team, run it with the key of an agent that writes the team (its own
  membership, its human's, or its default team), or pass `--visibility team --group-id <team>`
  for a team that agent writes. A human's default team reaches CLI ingests only through an
  agent linked to that human. A paper that must be public takes `--visibility public`.
  The flags scope the paper's own record (title, DOI, journal) and its `processed_by` stamp
  too (migration 246); its author agents stay world-readable (section 3.1 and
  [papers-tenancy-followup.md](papers-tenancy-followup.md)).
* **`create_claim_core`'s structural edges** (AUTHORED, HAS_TRACE, DERIVED_FROM) used to be
  written after the commit on the unstamped pool, best-effort. A group-visible claim is
  invisible there, so the edge's reference check refused them silently. For a group-visible
  claim they are now written on a viewer-stamped transaction, one per edge (still
  best-effort). Public claims keep the old path.
* A home group minted mid-request (an author's first write) is not in the viewer resolved at
  request start. `create_claim_core`, `persist_packet` and MCP `claim_helper::write_viewer`
  re-resolve the viewer once in that case, so the dedup find and the DS wiring see the row.

### 3.7 Workflows, and the other record types

A workflow write that declares no `tenancy` (`ingest_workflow`, `store_workflow` and their REST
routes) asks the resolver of section 3.2 what an undeclared claim would get. The row, its claims
and its edges take that one answer (`epigraph-ingest-executor/src/owner.rs`). A new generation,
or a step added to a plan, keeps the plan's own tenancy. Undeclared steps written under an
existing row that has no steps take that row's tenancy.

One difference from a claim: a team the caller writes only through its live human is not used.
Every later write to a plan needs the caller's own membership of the plan's group, so the caller
could not edit a plan it put there. The workflow lands private.

The response carries `visibility` and `owner_group_id` of a new workflow, and a
`visibility_note` whenever nothing was declared and it landed private, saying why.

No other record type has a default of its own to align:

| Record | Owner and visibility |
|---|---|
| evidence, reasoning traces, embeddings and other claim-derived rows | the claim's |
| edges | the endpoint meet; when public, the source's group for a claim-to-claim edge or one with a workflow end, and the writer's group for one with an evidence end |
| papers written by a document ingest | the ingest's, resolved by section 3.2 |
| workflow executions and their outcomes | the workflow's |
| experiments and their results | the hypothesis's |
| workflow runs, recall events | the caller's own control records |
| frames, contexts, perspectives, communities | declared instance-wide by the writer: shared registries |

`epigraph-operator list-split-plans` lists the workflows whose row, claims and `executes` edges
do not share one tenancy, from before this rule, from a share of the claims alone before
migration 524, or from a share of part of a plan. It is read-only. A person completes a share of
their own by sharing the workflow (§4.6).

## 4. Part B: publish later (and share private work with a team)

### 4.1 Why a definer

Three guards stand between an application session and the publish act. Each is right for every
other path, so none is relaxed:

1. 074 `claims_block_widening` refuses `group → public` without `allow_declassify`, and refuses
   a sealed claim **unconditionally**.
2. 115 `<table>_owner_immutable` refuses any non-privileged change of `owner_group_id`. That is
   what `private → team` is.
3. 072/110/120 propagation copies the claim's new tenancy onto derived rows, but **never widens
   an edge** (`AND NOT (e.visibility = 'group' AND m.v = 'public')`). An edge between two claims
   that are now public would stay group-only. The privatization revert handles this with
   `recompute_boundary_meet_conn` on a maintenance connection, which request processes do not
   hold (D9).

So migration **206** adds five `SECURITY DEFINER` functions, all owned by
`epigraph_maintenance`, `SET search_path = pg_catalog, pg_temp` with every public object
schema-qualified (migration 190's ratchet), EXECUTE revoked from PUBLIC and granted to
`epigraph_app`:

* two reads, `epigraph_writable_teams(agent)` and `epigraph_default_group(agent)`, which must
  answer the same on an unstamped `epigraph_app` connection, where the membership and group
  policies hide every row;
* three writes, `epigraph_set_default_group(group)`, `epigraph_publicize_claims` (§4.2) and
  `epigraph_share_claims_with_team` (§4.3).

The three writes' `UPDATE`s open
a transaction-local "write window" (`search_path = public, pg_temp`) and close it straight
after, because the legacy invoker triggers they fire (`trigger_validate_edge_refs` →
`validate_edge_reference`) call unqualified functions and inherit the caller's path.
The window puts `public` on the path the way the 117, 120 and 164 definers (for example
`epigraph_record_cascade_deferral` and `epigraph_team_group_add_member`) do, but those pin it
function-wide (`SET search_path = pg_catalog, public` in 117 and 120, with `pg_temp` appended
last by 190; `public, pg_temp` in 164). Here it is switched on at runtime with a
transaction-local `set_config(.., true)`, only around the write statements, and switched back;
206 is the only migration whose definers do this. Per `docs/tenancy.md#epigraph.allow_declassify`, the GUC is
an interlock and not an authorization. **The authorization is the function body.** It runs as
the session principal (`epigraph_principal_id()`), reads live memberships through
`epigraph_live_memberships`, and does not trust a caller-supplied identity.

The bodies keep their working set (the per-claim classification) in local variables and arrays,
never in a temporary table. A temporary table belongs to the calling session, not to the
function's owner, so a caller could create one of the same name first and have the body use it
with the owner's privileges. The same holds for an INVOKER function or trigger a definer runs,
since it runs as the definer's owner (the write window's `trigger_validate_edge_refs` →
`validate_edge_reference`). `definer_search_path_ratchet.rs`
(`no_function_keeps_state_in_a_session_temporary_relation`) refuses any such body that creates
or names a temporary relation: it scans every function outside the system schemas and
extensions, definer or not.

### 4.2 `epigraph_publicize_claims(p_claim_ids uuid[], p_reason text)`

For each claim, in one transaction and all-or-nothing:

The claims it may act on (the group-visible rows the session reads) are locked first, `FOR
UPDATE` in id order (545; `FOR NO KEY UPDATE` before). A row another session is changing, or is
writing a link to, is waited for, and the classification then reads what that session committed,
so an owner or visibility change, or a link, cannot slip in between the decision and the write.
The `workflows` rows of the plans that run the claims are locked before them, in the same way.
The wait is in short turns that hold nothing in between, so a link writer that goes on to write
the claim is never ended for it; after 5 seconds, or the session's `lock_timeout` when shorter,
the act answers `VIS04`, retry (409 `lock_conflict`), and nothing was changed. `narrow_claims` waits
in the same way; which links refuse it is decided before that wait (share-with-team, section 4.5).

Every id is classified first, in this order, and nothing changes unless every id comes out
`publicize` or `already_public`:

1. The row must exist and be readable by the session. Otherwise it is answered as `not_found`;
   existence of an unreadable claim is never disclosed.
2. The caller must be a registered person (migration 455, share-with-team ruling R1:
   `epigraph_is_human_operator`, a live registry row whose own OAuth client is a human one and
   active), else every readable id is `refused_not_human`, whatever memberships the caller holds.
   An operated agent, an agent that belongs to nobody and a suspended person are all refused; a
   declared `share_publicize` scope (370) admits none of them. The front ends refuse first a
   request that is not a person's own (a stdio session, an agent client's token, a delegated run
   token). An assistant that a person signed in as themselves is that person to EpiGraph.
3. It must be `visibility = 'group'`. An already-public claim is a no-op, `already_public`.
4. The caller must be authorized under **D-V2**, else `refused_not_admin`.
5. It must not be sealed (`claim_encryption` row), else `refused_sealed`. This is a returned
   outcome, not a raised error, and it is checked before anything changes. The 074 trigger is
   the backstop. Nor may anything sealed go with it (455, `epigraph_visibility_act_block`): a
   sealed saved version (`refused_sealed_version`), sealed evidence that is not pinned
   (`refused_sealed_evidence`), a sealed edge on the claim or its evidence
   (`refused_sealed_edge`). The claims' evidence is locked before this is read.
6. It must not be a proposal (455): a rejected candidate is `refused_rejected`, an unreviewed one
   `refused_not_committed`.

Then, for the `publicize` claims:

7. `set_config('epigraph.allow_declassify','yes', true)`, then `UPDATE claims SET
   visibility='public'` with the owner unchanged, then reset the GUC to `''` in the same body.
   The UPDATE moves a claim only while it is still `group` and still owned by the group it was
   classified under. If fewer claims move than were classified (a claim that was not locked
   because it became readable only after the lock, then changed), the call raises `VIS04`
   (SQLSTATE 40001) and nothing is changed; the repo maps it to a `State` refusal (409 over
   REST), and a retry classifies the new state. Propagation copies `public` onto the 17 derived
   tables. Pinned evidence stays `group`, and its owner never moves.
8. Recompute the edge meet for every edge incident to the claims, **widening allowed**. This is
   the same CASE as `recompute_boundary_meet_conn`: both endpoints public and in writer scope →
   `('public', writer_group_id)`, otherwise world. One endpoint still private → the private
   side's group. An edge explicitly declared `('group', G)` between public endpoints is kept,
   as 120 does on INSERT. That declaration is not recorded, so the rule is narrowed: only edges
   whose whole `(visibility, owner_group_id, co_owner_group_id)` tuple equals the meet that the
   old tenancy produces get rewritten. Anything else was a declaration and is left alone.
   A claim or workflow link whose source belongs to a group that neither the publisher nor the
   person who stated the link writes for keeps its pair and is not counted (migration 546, trigger
   `edges_tenancy_source_link_hold`): a public link speaks for the group of its source, so that
   group states it. The claim itself is published. An agent whose live human operator writes a
   team writes for it here too; while agent scopes are armed (migration 370), an agent writes for
   a group only with a live `edge_write` scope there. A privatization plan's revert makes such a link public when the
   plan's apply recorded it as public (`edge.apply` in `privatization_audit`), or when the group
   that would own it is the plan's target group or the personal group of whoever stated it. A plan
   also records a link that another plan keeps private, while that plan's move is the newest decision
   about its end, so the last of them to be reverted gives it back. When the owner of the link's
   target takes the target back in between, the record ends there. A publish of the link's other
   end during the plan, by the team that owns the link, counts as well: the publish would have
   made the link public, so the plan's revert does, for a link its apply found (`edge.found` in
   `privatization_audit` records a private one). The team is read from the publish's own event
   (`owner_group_ids`, step 9): a target that became the link's team's afterwards does not count,
   and a publish by a person who writes for both teams counts for the claim's team only, so such a
   link stays private until its team states it again.
9. Insert one `security_events` row, `event_type = 'claim.publicized'`, with `agent_id` set to
   the principal and details `{claim_ids, owner_group_ids, reason, edges_widened,
   evidence_kept_private, migration, session_user}`.

It returns per-claim `(claim_id, outcome)` where outcome is `publicized | already_public |
not_found` or one of the `refused_*` outcomes above. If any id is `not_found` or `refused_*`,
nothing is changed and the classification is returned as it stands. The repo wrapper
(`ClaimRepository::publicize_conn`) answers `not_found` as a missing claim and any refusal as a
designed refusal, so a caller never sees a partial act.

**The provenance history turns public only in part** (migration 457). The `provenance_log` rows
about the claim, and about each edge that turns public with it, that carry no payload (create,
update) become public. A row that carries a `patch_payload` written while the record was a group's
(a patch's before and after values, a `mark_duplicate` reason) keeps its tenancy: that group still
reads it, and nobody else does. On an edge two groups co-owned, it stays with members of both. A
patch made after the publish is public. So a reader outside the group cannot tell from the ledger
that earlier patches exist, and must not read it as complete.

A row that stayed behind stays with the group that wrote it, also when the record is narrowed into a
different group. It returns when its record is back at **exactly the tenancy the row was written
under** (owner, visibility and, for an edge, co-owner), which 457 records per payload row in
`provenance_log_written_tenancy`:

- a claim shared and taken back, or restricted and restored, has its patches back with the readers
  they were written for;
- a patch made while the record was public is hidden when the record is narrowed, and public again
  when it is published under the same owner. Patches written under the group are not;
- a payload row from before 457 has no recorded tenancy. It stays with its group while the record is
  public, and does not return.

The recorded tenancy names the record's former group, so no application session can read it.

**Moves between groups that are not a publish** take the record's rows along, payloads included. For
an edge between two claims, how the ends move matters:

- both ends in ONE act: the edge moves from group to group, and the new group reads its earlier
  patches;
- one end at a time: in between, the edge is co-owned and only members of both groups read it. When
  the second end follows, the edge is the new group's alone. Its earlier patches stay with members
  of both groups;
- taken back, in either way, the edge is the first group's again, and so are the patches that group
  wrote. A patch made while the edge was co-owned stays with members of both.

### 4.3 `epigraph_share_claims_with_team(p_claim_ids uuid[], p_group_id uuid, p_reason text, p_hull boolean)`

This handles `private → team`. Each claim must be `('group', H)`, where `H` is the caller's home
group (its own personal group, or its operator's for an operated caller). The caller must be a
live writer or admin of `H`, the group that owns the claim, whoever wrote it (migration 430:
control follows the owner group, and the credit in `claims.agent_id` confers none, so an author
with no write membership of `H` is refused and a writer of `H` shares what another member wrote
there). Below 430 the arm was "the claim's author, or a live admin of `H`". `p_group_id` must be a team
the caller writes by its **own** live membership (`epigraph_writable_teams(caller)` rows with
`via = 'own'`, migration 242) and must not be `H`. Only a registered person shares (455, §4.2
item 2): an operated agent may write into its human's teams (D-V3), but it does not move existing
work out of a group on its own authority.

A registered person who still carries an operator link has the OPERATOR's personal group as `H`.
It is another person's, so from it they share only what they wrote (455).

Every id is classified first, in this order, all or nothing as in §4.2:

| Outcome | When |
|---|---|
| `not_found` | no such claim, or the session cannot read it |
| `refused_not_human` | the caller is not a registered person (455); every readable id gets it |
| `refused_not_private` | the claim is public, or owned by a group other than `H` |
| `refused_not_writer` | the caller is not a live writer or admin of `H` (430; `refused_not_author`, "neither wrote it nor is a live admin of `H`", below 430) |
| `refused_not_author` | `H` is an operator's group and the caller did not write the claim (455) |
| `refused_sealed`, `refused_sealed_version`, `refused_sealed_evidence`, `refused_sealed_edge` | the claim, or a row that would go with it, is sealed (its key material is bound to its group); §4.2 item 5 |
| `refused_rejected` | it is a rejected proposal; an unreviewed one may be shared, so that a team can review it |
| `refused_not_team_writer` | the caller has no own writer or admin membership of the target, or it is `H` |
| `refused_share_readers_losing` | a live member of `H`, other than the caller and the agents they operate or operated, does not read the target and would lose the claim (455; ruling R2 leaves such an act to an operator) |
| `share` | to be moved; returned as `shared` once moved |

The rows are locked before they are classified, as in §4.2. If every id is `share`, the
function runs `UPDATE claims SET owner_group_id = p_group_id` on the claims still owned by `H`
and still `group`, and raises `VIS04` (nothing changed) if fewer move than were classified, so
it never answers `shared` or writes the audit row for a claim it did not move. Visibility stays
`group`, so this is not a widening and the GUC is not armed. Propagation re-owns the derived
rows. Pinned evidence keeps its pin owner. Edges take the meet as usual, since narrowing and
group-to-group moves are not blocked. One `security_events` row, `claim.shared_with_team`, is
written. `narrow_claims` (396) is the way back, and since 455 it asks for what the act asks: a
registered person, signed in as themselves. There is no `team → other team`.

**The team can read earlier values.** A share takes the record's patch history along (§4.2), so the
team will be able to read the earlier values of everything shared, not only the current text.
Earlier versions are included by default; `hull: false` leaves them out, and the shared claims' own
old values are still readable by the team then. Undoing the share ends that access.

**Saved revisions (migration 456, share-with-team ruling R9).** With `p_hull` the act also moves
the claims' saved revisions: the `supersedes` chain both ways and the step-lineage siblings, to a
fixed point, among the rows of `H` only. Each round is locked before the next is read, so a
revision committed while the act waited is taken along; one that changed after it was read fails
the call (`VIS04`), and a retry reads the new state.

* Every row is classified as if it had been named, so a sealed revision refuses the call under its
  own id. The answer's `reached_from` says whose revision it is (NULL for a named claim).
* `refused_lineage_elsewhere`: a revision next to the claim is in a THIRD group and the caller
  reads it. Opt out, or move that revision first. A revision the caller cannot read is never
  mentioned, and one that is public, or already in the target, does not stop the act.
* A rejected proposal is left behind, with whatever lies past it.
* More than 500 rows in all is refused (`VIS03`); so is a NULL `p_hull`.
* The audit row's `claim_ids` names every moved id (396's undo window matches on it), and
  `named_claim_ids` and `hull` say what was asked.

The three-argument form is the same act without revisions, for a binary built before 456.
Publicize takes no revisions: publishing a draft's history is a separate decision, so the answer
lists the revisions that stay behind instead.

### 4.4 Surfaces

Share and publicize **preview by default** (MCP and REST alike): the act runs only with
`dry_run: false`. Besides `{results}` the answer carries

* `changed`: whether anything was changed;
* `next_step`, on a dry run: how to go ahead, with what the preview does not list, or that the call
  would be refused;
* `results[].revision_of`: the claim a moved revision belongs to;
* `undo`: `{to, claim_ids, workflow_ids?}`, the `narrow_claims` call that takes the act back: every moved
  claim, whoever wrote it (share-with-team ruling R12);
* `revisions_left_behind`: revisions the caller reads and the new audience does not. After
  `narrow_claims`, those the wider audience still reads;
* `workflows`, on a share: the workflow rows that moved with their plan, or stayed (§4.6).

`narrow_claims` acts by default and needs a `reason`; `dry_run: true` answers what it would do,
changes nothing, and is refused with a `reason`, so that a server too old to know `dry_run`, which
requires one, refuses it too. Its
answer carries `authors`: the author names the caller's act had shown that are hidden again, and
those that stay because something else names them (migration 516;
`docs/tenancy/papers-tenancy-followup.md` section 8), and `documents`: the documents that act had
opened with the claims, back in their group or kept with why (migration 570, the same section).

`hull` (share, default true) turns the saved revisions of §4.3 off.

* MCP `publicize_claims {claim_ids: [..≤500], reason}`, `share_claims_with_team {claim_ids,
  group_id, reason, hull?}` and `set_default_group {group_id?, private?, agent_id?}` (the last two since
  209, section 7.3). All need `claims:write`
  (`scope_map.rs`). Each runs on the caller's own stamped transaction (`begin_author_stamped_tx`)
  and calls the definer.
* REST `POST /api/v1/claims/publicize`, `POST /api/v1/claims/share-with-team`,
  `PUT /api/v1/agents/me/default-group` and (209) `PUT /api/v1/agents/:id/default-group`, with
  the same bodies and the `claims:write` scope, on
  `AppState::write_as`. Refusals map by kind: 400 input, 403 authority, 409 state. An act that
  lost a deadlock or whose claims stayed in use (545), or a share that met a late claim another
  change holds, is a 409 with the code `lock_conflict`
  (`docs/conventions/lock-conflict-retry.md`): nothing moved, send it again (a share: preview
  it again first). A claim the
  caller cannot read is 404, exactly as a missing one.

Repo wrappers: `ClaimRepository::publicize_conn`, `share_with_team_conn` and
`set_agent_default_conn` (209; it replaced 206's `set_default_group_conn`).

### 4.5 Sharing or publishing a subgraph, with a dry run (backlog 02d9e9a1)

Both acts also take a `selection` instead of `claim_ids` (MCP and REST alike):
`{root, edge_types?, direction?, max_depth?}`, defaulting to `decomposes_to` and `supports`,
`outgoing`, depth 3 (at most 10). `edge_types` is limited to claim-to-claim structural and
epistemic links (`decomposes_to`, `supports`, `corroborates`, `elaborates`, `specializes`,
`generalizes`, `refines`, `section_follows`, `continues_argument`); every stored spelling of each
is followed. Unless `dry_run` is false either form returns the plan and changes nothing (the
transaction is dropped). A planned claim's saved revisions join the plan with it (`revision_of`);
one that may not move makes the claim a boundary, and the boundary names it
(`because_of_revision`).

The walk (`epigraph_engine::visibility_act::plan`) adds no authority:

* It runs on the caller's own stamped transaction and reads edges and claims through the
  caller's viewer (`EdgeRepository::claim_neighbors_for_selection`, in-force edges only), so a
  claim or edge the caller cannot read is never followed or named.
* Every claim it reaches is classified by the act's own definer
  (`ClaimRepository::preview_publicize_conn` / `preview_share_with_team_conn`). The preview adds
  one id that names no claim, so the definer returns its classification before writing, and it
  runs inside a savepoint that is always rolled back.
* A claim the definer would move joins the plan, and the walk continues from it (for publicize,
  an `already_public` claim too). Any other claim is a **boundary**: it is reported with the
  definer's reason (`refused_not_private`, `refused_not_writer`, `refused_not_admin`,
  the `refused_sealed*` family, `refused_not_team_writer`, `refused_not_human`, and the rest of
  §4.2 and §4.3), or as `not_current` for a
  superseded claim, the root included (a superseded root refuses the act as a state refusal:
  409 over REST, `INVALID_REQUEST` over MCP). A boundary is left untouched and the walk does not pass through it.
* The act then runs on the planned ids exactly as on an explicit list: the same definer, the same
  cascade and refold for each claim, all or nothing, and one audit row naming every moved id.
* A root the caller cannot read answers exactly as a missing claim (`not found` / 404), dry run or
  not. A root the definer refuses is refused with its reason.
* A plan of more than 500 claims, or a walk reaching more than 2,000 claims in all, is refused
  whole (input, 400); its dry run reports `capped: true`.

When the act would run (claims to move, not capped, and for an id list no refused id), the dry run
also runs the act once inside a savepoint it rolls back, and reports what it did to the planned
claims' edges and evidence (`plan.effects`). An edge is listed only when the caller can read both of
its ends. One with an end the caller cannot read is not listed, and the act may change it too;
`next_step` says so on every preview that would act, whether or not there is such an edge. Evidence
is listed as far as the caller can read it. The lists are
`edges_widened` (public after and not before, or no longer requiring a group it required),
`edges_kept` (still requiring every group it required: an edge to a claim that stays behind, a
declared edge), each with its `before` and `after` tenancy (`after` is `null` for an edge the
caller can no longer read after the act, reported kept); `evidence_moved` (a count) and
`evidence_kept` (rows that stay behind, such as evidence pinned private by migration 110). A
publicize's preview also has `experiments_published` (`{experiment_id, hypothesis_id,
has_protocol, results}`) when it publishes a hypothesis that has experiments: an experiment has its
hypothesis's visibility, and its results have the experiment's (migration 426), so both become
public. `results` counts them. A protocol is text that may restate claims that stay private: the
list names those experiments first, without the text, and `next_step` asks to read them. The act's
own cascade decides what is listed, so of that the report cannot drift from the act. Lists stop at
5,000 rows each (`truncated`).

When a publicize publishes a workflow (`workflow_ids`), the two edge lists also cover the links of
each generation it publishes, to claims and to other workflows: a link the claims' own publishing
left in the group is widened there, and a declared link or one to a private operation atom is kept.

The effects name no group the caller is not in. They cover only the claims the act would **move**
(`publicize` / `share`) and the workflows it would publish: an `already_public` claim the plan passes through (as like as not someone
else's) is handed to the act, which leaves it, and is not reported on; with nothing to move there
is no trial and `effects` is empty. Every stored `owner_group_id` / `co_owner_group_id` outside
the caller's own groups (its memberships and writable groups; for an elevated session only its
writable groups) is withheld: `null`, with `owner_group_withheld` / `co_owner_group_withheld`
set. Edges are classified on the stored values first, so a withheld group still counts. No claim
read surface returns another group's id, and a dry run must not become one.

The response is the usual `{results}` plus, for a selection or a dry run,
`{dry_run, plan: {selection, claims: [{claim_id, depth, outcome, reached_from?, relationship?}],
boundaries: [{claim_id, depth, reason, detail?, reached_from?, relationship?}], capped,
effects?}}`.

A selection follows no workflow link; a whole workflow is shared as in §4.6. Tests:
`epigraph-mcp/tests/visibility_selection_app_role.rs`,
`epigraph-db/tests/selection_walk_visibility.rs` (the walk's own claim and edge predicates, with
row security off) and
`epigraph-api/tests/claim_visibility_http.rs::share_a_selection_over_http_with_a_dry_run`.

### 4.6 Sharing a workflow (migration 524, backlogs 159c1462 and b40a1dfc)

A hierarchical plan is a `workflows` row, its `executes` edges and the claims they name.
`share_claims_with_team` (MCP and REST) keeps them together:

* **`workflow_id`** instead of `claim_ids` or `selection` shares the whole lineage of that id: every
  generation's row, its edges, and every thesis, phase and step claim with every version of a step.
  All or nothing. There may be no claim left to move, only rows: that completes an earlier share
  of the claims alone. `hull: false` is refused.
* **Claims by id or by selection** take their workflow's rows along once the team can read the
  whole plan. A share of part of a plan is still allowed; the rows then stay.
* **`workflows`** in the answer has one entry per generation: `{workflow_id, canonical_name,
  generation, outcome, detail?, claims_behind?, records_moved}`. `shared` moved; `refused_*` stayed,
  `detail` says why, and `claims_behind` names the plan claims the team cannot read yet.
* **`unreadable_parts_left_out`**, once a row moved (or would, on a dry run), says `true` or `false`:
  whether a generation or a plan claim stayed because the caller may not read it. It never says how
  many or which. A `true` explains why the team cannot add a generation: its members must read the
  whole lineage. `narrow_claims` answers it too.
* **Who may** is the rule for claims (§4.3), decided by `epigraph_share_workflow_rows`: a registered
  person, a live writer of the home group the rows are in, a team they write by their own
  membership, no reader of the home group left out, no sealed edge.
* **What follows the row:** its edges, and its execution records and outcome reports except the
  ones their reporter owns.
* **Operation atoms (level 3)** go along with `workflow_id` when only this workflow uses them, and
  come back with the undo. An atom is one claim for every plan and document with that text, so one
  that another workflow executes, a claim outside the plan decomposes to or a paper links stays, and
  so does one the caller may not share. Each other version of an atom is judged the same way.
  Neither holds the workflow back; `plan.workflow.operation_atoms_left` lists them (`claim_ids`
  shares the first kind). A use counts when the caller can read the link it is made over. Any other
  use is not mentioned, and the atom goes with the workflow as if it were not there. A teammate's
  generation that repeats an atom the team cannot read gets an atom of the team's own. Atoms count
  towards the 500 claims of one call. A share by ids takes the atoms it names.
* **The undo** is the answer's `undo`: `narrow_claims {to: "private", claim_ids, workflow_ids}`,
  by the person who shared it, inside the undo window or while no reader loses the row. When rows
  moved, `claim_ids` also names the plan claims that were with the team already, because a row goes
  home only with its plan. The operation atoms are not part of that: if one of them may not go home,
  the refusal says so, and the call goes ahead without its id. That atom stays with the team. It is
  refused once the workflow was built on: a generation, a step or another link added since. A link
  names its signer, which for a tool's link is the server and not the person who drew it. So a link
  that is unsigned, or signed by an agent that does not read the home group, counts whoever drew it:
  the sharer's own later `add_step` too. "Since" is decided by a list of the rows' links in the
  share's audit row. That row is the sharer's to read, so it holds only links the sharer reads, and
  a link it leaves out for that reason counts by its time. A link that lands while the undo waits
  for its locks does not count, as for a claim (share-with-team, section 4.5); the row then goes home and the link with it,
  unless it brought the plan a step that is still the team's. It is also refused (`refused_records_since`) once the workflow has a run record or
  an outcome report that the share's audit row does not list, whoever filed it, the sharer
  included: `records_since` counts them and `records_since_ids` names the ones the caller reads. A
  share whose audit row has no such lists is refused as `refused_records_unknown`.
* **Without the person's own sign-in** (a stdio session, an agent client's token) `narrow_claims`
  moves no row. The rows whose plan claims it took to another group are listed in `workflows` as
  `refused_needs_own_sign_in`.
* **`publicize_claims` publishes a row only when it is named** (`workflow_ids`, migration 568),
  never because its claims became public: a workflow that was not named is listed as
  `refused_not_named` and stays. A named one goes whole (`publicized`) or the call is refused and
  nothing changes: every plan claim the caller reads must be public, by this call or already
  (`refused_plan_private` with `claims_behind`; operation atoms do not count), and the caller must be
  a live admin of the group that owns the row (`refused_row_not_admin`). Its links between public
  ends, run records and outcome reports become public with it, except the records their reporter
  owns and the links declared for a group. `workflow_ids` may be given alone when the plan is public
  already. The audit event is `workflow.publicized`. The owner group is unchanged, and
  `narrow_claims` does not take the row back: `undo` does not name it. When it takes plan claims of
  a public workflow back, its answer, preview or act, lists the row in `workflows` as
  `refused_stays_public`. Everyone then also reads the
  id of the agent that submitted it (`metadata.epigraph_submitted_by`). What is added to a public workflow
  later is public too, unless it is written as private: a generation (`ingest_workflow` with a
  private `tenancy` keeps it private; `improve_workflow_hierarchy` has no such choice), a step
  (`add_step`, `evolve_step`), a run record and an outcome report (private when their reporter owns
  them). A generation or plan claim the caller cannot read is left out: it stays as it is, is not
  named, and the answer says `unreadable_parts_left_out: true`; the preview's `next_step` says so
  too.

**Locks.** A share takes its home group's share lock first (§4.3), then the rows of every workflow
it concerns in id order, then the claims in id order, then the edges. A narrowing takes no group
lock and starts with the rows. `add_step`, `evolve_step` and `delete_step` also lock the row before
the claims, so a step added meanwhile waits and lands where the plan is. A row or claim found only
after that pass is not waited for: the act answers "retry" and changes nothing. Tests:
`epigraph-mcp/tests/workflow_share_app_role.rs`,
`epigraph-api/tests/claim_visibility_http.rs::share_a_workflow_over_http_and_take_it_back`.

## 5. Tests (app role, `ScopedPool::connect_downgraded_for_tests(.., "epigraph_app")`)

`crates/epigraph-mcp/tests/claim_visibility_controls_app_role.rs` (12 tests):

* A member writes with no `visibility`. The claim lands `('group', team)`. Another team member
  reads it, and a non-member gets not-found. Derived evidence and trace rows match the claim.
* `private` lands `('group', home)`, which the teammate cannot read. `public` lands
  `('public', home)`, which the non-member can read.
* `team` with `group_id` naming a group where the author is a `reader` is refused, and nothing is
  written. A group the author is not in is also refused.
* D-V1: several teams and no default → private with a note; `set_default_group` then makes
  the next write land in the default team.
* D-V3: an operated agent writes into its live human's team.
* D-V3 read counterpart (migration 234): the same operated agent reads its live human's teams, including one where the human is only a `reader`, and reads back the claim it just wrote there. Its writable set does not grow.
* D-V4: a resubmit under another visibility returns the existing claim, unchanged, with a
  `visibility_note`.
* `publicize_claims` by a team admin (D-V2) works. The claim and the edge to a public claim
  become public, a pinned evidence row stays group, and the `claim.publicized` row exists. A
  writer is refused and nothing changes. A non-member is answered as not-found.
* A sealed claim is refused by `publicize_claims`, and a direct `UPDATE` by the app role is still
  refused by 074.
* `share_claims_with_team` moves a private claim to the team, after which the teammate reads it.
* A caller session that plants same-named temporary tables (with rows and a trigger that would
  rewrite a classification) before calling either act changes nothing: both answer with their
  own refusal, no claim moves, the trigger never runs and the planted rows stay as planted.
* A privileged session changes a claim's owner and has not committed when `publicize_claims`
  (or `share_claims_with_team`) is called on it. The call waits, then decides against the
  committed owner: the admin of the old owner is refused as a non-admin of the new one (the
  author's no-longer-private claim is refused as not private), the claim stays where the other
  session put it, and nothing is audited.

`crates/epigraph-api/tests/claim_visibility_http.rs` (3 tests): the REST write surfaces
(`/claims`, `/submit/packet`) honour `visibility`, the three REST acts answer as MCP does, and a
REST resubmit that matches the caller's existing private claim reports its stored tenancy and
the "NOT re-scoped" note.

`crates/epigraph-db/tests/definer_search_path_ratchet.rs`
(`no_function_keeps_state_in_a_session_temporary_relation`): no function body a definer can run
(definer or INVOKER, so its helpers and triggers too) creates or names a temporary relation.

`crates/epigraph-core/src/tenancy.rs`: `VisibilityChoice::parse` unit tests (bad pairs refused).

Legacy pins changed by the new default (§3.6): `host_writer_packets_armed.rs` (P1 private;
Q0 refusal, Q1/Q2 with explicit `public`), `claim_routes_bind_the_caller.rs` (the batch control
now measures the stamped structural edges), and the explicit-`public` fixtures.

## 6. Decisions (owner, 2026-11-05)

* **D-V1 default team.** If `agents.default_group_id` is set and still a team the author may
  write, it is used. Otherwise the author's own human's `default_group_id` is used under the
  same condition, checked on its own, so a stale default of the agent's never hides a valid one
  of its human's. Otherwise the single team the author may write. Otherwise the write is
  **private**, and the response carries a `visibility_note` saying why: no team, or several and
  no default. A default write **never** falls back to public. `default_group_id` (062) was
  unused. Migration 206 adds `epigraph_set_default_group`, served as MCP `set_default_group`
  and REST `PUT /api/v1/agents/me/default-group`, validated against the same team list and
  audited (`agent.default_group_set`). Amended 2026-11-12 (section 7): a default can also be
  private, which beats every team in this chain.
* **D-V2 who may publicize: team admins only.** It takes the caller's **own** live `admin`
  membership of the claim's owning group, and the caller must be a registered person (455). An
  operated agent does not inherit its human's admin role for this act. There is no second approver, and every publicize writes a
  `claim.publicized` `security_events` row. A private claim can be publicized too, because its
  owner is the human's personal group, where the human is admin.
* **D-V3 readers and crew agents: the operator's membership counts for writes.** A `reader`
  membership never admits a team write. An agent may write a claim into team T if it holds
  `writer`/`admin` in T itself, or if its **live human** (`epigraph_human_of(agent, true)`)
  writes T. That is the claims trigger's own writer-scope rule (`epigraph_require_writer_scope`
  → `epigraph_operator_writes_group`). The author-stamped transaction then carries T in its
  writable set for that one write (`Viewer::with_team_write_grant`, admitted only from
  `epigraph_writable_teams`), so 077's `WITH CHECK` agrees with the trigger.
* **D-V3's read counterpart (owner decision 2026-11-21, migration 234): an operated agent reads
  where its live human reads.** `Viewer::resolve` adds every active team or community its live
  human holds a live DIRECT membership of, at any role, to the agent's READ set. A group the human
  reaches only through a role binding is left to that binding's `agent_mode` (179)
  (`epigraph_readable_teams`, `via = 'operator'`). The writable set is unchanged: a team write
  still needs D-V3's writer rule and `with_team_write_grant`. Before 234 an operated stdio
  signer could write into its human's team and then not read the claim back.
* **D-V4 duplicates across visibilities: return the existing claim, flagged.** When
  `create_or_get` returns an existing claim whose `(visibility, owner_group_id)` differs from
  the request, the claim is returned unchanged. The response carries its real visibility and a
  `visibility_note` naming the difference and the tool that widens it. Nothing is silently
  re-scoped and no second row is created. As before, an exact resubmit still writes its
  evidence and trace onto the existing claim, and they inherit that claim's tenancy.
* **D-V5 callers that must now pass `public`: none.** Every caller-facing claim write defaults
  to team. Work that should be public is published later with `publicize_claims`. The
  system-agent and registry writers in §3.5 are unchanged. Confirmed for delegated packets on
  2026-11-05: an epiclaw-host packet that names no `visibility` lands private in the human's
  group, and is refused where the host has no membership and only the legacy policies
  admitted it (§3.6). The host changes, not the default.

## 7. A private default, set by the agent or by its live operator (migration 209, 2026-11-12)

### 7.1 The ruling

Operator ruling, 2026-11-12. The operator wants his own default team to be NDI. The agents he
operates must not inherit it: the epiclaw container agents, the recorder, and the stdio MCP
agents. Under section 3.2 they would. An operated agent writes every team its human writes
(D-V3). So once the human sets a default team, or writes only one team, a write by one of those
agents that names no visibility lands in that team, and every member of the team can read it.
The ruling: "epiclaw defaults to my private group". A write by an agent that names no visibility
lands PRIVATE in its home group unless the agent asks for a team. For an operated agent, the
home group is its operator's personal group (`default_decl_for_author` → `operator_group_id`).

### 7.2 Representation and resolution

`agents.default_private boolean NOT NULL DEFAULT false`, beside 062's `default_group_id`, with
`CHECK (NOT default_private OR default_group_id IS NULL)` (`agents_default_private_or_group`).
The three states are:

| `default_group_id` | `default_private` | meaning                                           |
|--------------------|-------------------|---------------------------------------------------|
| NULL               | false             | no default of its own: inherit the live human's    |
| T                  | false             | team T (checked writable at every write, as 206)  |
| NULL               | true              | private                                           |

Why not a sentinel in `default_group_id`. The FK rules out a made-up id. The only real group that
could mean "private" is the home group itself, and a home group is never one of
`epigraph_writable_teams`. Any reader that does not know the convention would therefore treat it
as a stale team, skip it, and fall through to the human's default team. That reader could be
206's resolver, an old binary during the rollout, or a later caller. Falling through is the leak
the ruling closes. The home group also moves when the operator link changes. Why not a
`default_visibility` text column: D-V1 says a default never resolves to public, and a boolean
cannot be widened into one.

The app role has no UPDATE on either column (118's column grant). The definers below are the
only writers.

Resolution (`ClaimRepository::resolve_visibility_choice`, `Default` only):

1. The agent's own `default_private` (`epigraph_default_private(agent)`): private.
2. The agent's own default team, if still writable (206).
3. Only when 2 found nothing usable: the live human's `default_private`
   (`epigraph_default_private(epigraph_human_of(agent, true))`): private. A human that defaults
   to private passes that on to agents that set nothing.
4. The live human's default team, if writable (206).
5. The single writable team (206).
6. Private, with D-V1's note (206).

An explicit visibility always wins. `private`, `public`, `team` with a `group_id`, and `team`
without one all ignore a private default. `team` without a `group_id` resolves through steps 2,
4 and 5, because the caller asked for a team.

### 7.3 Who may set it, and the surfaces

`epigraph_set_agent_default_group(p_agent uuid, p_group uuid, p_private boolean) RETURNS text`
is a SECURITY DEFINER on 172's form, owned by `epigraph_maintenance` and granted to
`epigraph_app`. It reads the caller from `epigraph_principal_id()` and admits:

* `self`: the principal is `p_agent`;
* `operator`: the principal is a registered live human operator (`epigraph_is_human_operator`)
  holding a **live, non-retired** `operator_links` row for `p_agent`.

Anyone else gets `VIS05` (42501) with nothing changed. The refusal does not say whether the agent
exists. A retired link confers nothing (107 section 7). Neither does a 149 author-binding
allowance, which binds an agent's writes to a human without a link. Such an agent can still set
its own default.

A team must be one of `epigraph_writable_teams(p_agent)`, checked for the agent, not the caller
(`VIS02`). A team and `private` together are refused (`VIS03`).

Each call writes one `security_events` row, `agent.default_group_set`. Its `agent_id` is the
caller, as 077's `security_events_append` requires. Its `details` hold `target_agent_id`, `via`,
`operator_id` (when `via = operator`), `previous`, `previous_private`, `default_group_id`,
`default_private`, `migration: 209` and `session_user`. The UPDATE must move exactly the one
locked row, or the call raises `VIS06` instead of auditing a change that did not happen.

206's `epigraph_set_default_group(uuid)` keeps its signature and now delegates to the new
function for the principal. It therefore clears a private default when it sets a team (the CHECK
requires that), and it still writes exactly one audit row.

Surfaces, all on the caller's stamped transaction (the CLI stamps `--operator`):

* REST `PUT /api/v1/agents/me/default-group` and `PUT /api/v1/agents/:id/default-group`. The
  body is `{"group_id": T}`, `{"private": true}`, or `{}` / `{"group_id": null}` / `null` to
  clear. Both a group and `private` is a 400. Refusals are 403. The response is `{agent_id,
  default_group_id, default_private, set_by: self | operator, writable_teams}`.
* MCP `set_default_group {group_id?, private?, agent_id?}`, with the same response.
* `epigraph-operator set-default-group --operator <human> --agent <id> [--agent <id> ...]
  (--group <id> | --private | --clear) [--apply]` on `EPIGRAPH_OPERATOR_MAINTENANCE_DSN`. Without
  `--apply` it is a dry run that executes the definer and rolls back, so a refusal shows before
  anything is committed. All listed agents are set in ONE transaction: one refused agent refuses
  them all (exit 1). The maintenance DSN is already privileged, so the CLI adds no authority: it
  applies the definer's rules to whoever `--operator` names, and first refuses an `--operator`
  that is not a registered live human operator (otherwise `--operator X --agent X` would pass the
  `self` arm for any agent X and be audited as that agent's own act). The audit row's
  `session_user` names the maintenance login.

### 7.4 What changes for existing callers

* **Nothing changes until someone sets `private`.** Every existing agent migrates to
  `default_private = false`, which is 206's behaviour exactly. An agent with no default of its
  own still inherits its human's team (tested).
* **An agent whose default is private, or whose live human's is,** now lands a no-visibility
  write private in its home group. Before, it landed in its own or its human's default team, or
  in its only team. Its writes also carry a `visibility_note` saying the default was private. A
  workflow that relied on those writes being readable by team members must name the team on the
  write (`visibility: "team"`, with or without `group_id`) or move the claims later with
  `share_claims_with_team`.
* **206's setter now clears a private default** when it sets a team or clears. An old binary's
  `set_default_group` therefore undoes a private default the operator set. Deploy the binary
  together with the migration.
* **Deploy order.** Apply 209, roll out the binary, and only then set private defaults. A 206..208
  binary ignores `default_private` and would still send those agents' writes to the human's
  default team. Undo is `docs/runbooks/209-undo.sql`. It **loses** every private default, so
  those agents inherit the human's team again.
* **Response shape.** The default-group responses gain `default_private` and `set_by`. MCP
  `set_default_group` gains the optional `private` and `agent_id`. Existing callers that send
  only `group_id` are unaffected.
* **Audit readers.** 209's `agent.default_group_set` rows name the target in
  `details.target_agent_id`, and `agent_id` is the caller. For a self-set those are the same
  agent, as 206's rows were. For an operator-set, `agent_id` is the operator.

### 7.5 Tests

`epigraph-mcp/tests/claim_visibility_controls_app_role.rs` Part D (application role):

* the human's default is NDI and the agent is set private by its operator, so the agent's
  no-visibility write lands in the operator's personal group, an NDI reader cannot read it, and
  one audit row is written with the previous and new values;
* an unset agent still inherits the human's team, where the human writes two teams so the
  single-team fallback cannot explain it;
* private beats the single-team fallback;
* an explicit `team` (with and without a group) and `public` beat a private default;
* a stranger human operator, a sibling agent and an unknown agent id are refused with nothing
  changed or audited, and the agent can set and clear its own default;
* a retired link is refused, and the same operator on a live link is admitted;
* a human operator revoked after linking (its link stays live) is refused;
* a team must be writable by the agent, and the CHECK refuses both values at once;
* 206's setter clears a private default and audits once.

Also: `epigraph-api/tests/claim_visibility_http.rs` (both REST routes),
`epigraph-cli/tests/operator_set_default_group.rs` (the CLI against a NOSUPERUSER maintenance
login: dry run, apply, all-or-nothing refusal, foreign operator), and
`epigraph-db/tests/agent_default_private_undo.rs` (the undo returns the catalog below 209 and
restores 206's setter byte for byte, hashed by `pg_get_functiondef`, so SECURITY DEFINER and
the pinned `search_path` count). `app_role_table_lockdown.rs` pins that the application role has
no UPDATE on `default_group_id` or `default_private` (42501).

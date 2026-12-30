# Follow-up: tenancy for an ingested paper's own record

Status: option 2 (section 3) chosen by the 2026-11-16 design decision (backlog 34864fb5), and
implemented for the `papers` row by migration 246 (section 6) and for a non-public ingest's
name-derived author nodes by migration 405 (section 7). Still open: widening and merging a paper
or an author node on publicize/share, and the narrowing rule (section 7). An author named by an
explicit `agent_id` is that existing agent, and an existing agent stays world-readable as an
identity whatever `visibility` you pass, so do not name one in a document whose author list is
itself confidential.

The sections below are the original design note (operator ruling, 2026-11-11: document the gap
in the claim visibility work and close it in a follow-up), kept as written.

## 1. The gap

A `team` or `private` ingest scopes the claims it creates, with their evidence, traces and
`asserts` edges ([claim-visibility-controls.md](claim-visibility-controls.md) section 3.1). It
does not scope the rest of what it writes. Every session can read these rows whatever the ingest's
visibility:

| Row | Written by | Why it is world-readable |
|---|---|---|
| `papers` (id, `doi` or synthesized `urn:epigraph:doc:*` key, `title`, `journal`) | `ensure_paper_node` → `PaperRepository::get_or_create`, on the pool, before the walk, with no `VisibilityChoice` | `papers` has no row-level security in any migration (127: "papers and workflows carry no tenancy") |
| author agents (`agents`, one per paper author, `did_key_for_author`) | the walk's step 3 | `agents` is readable by every session (its policy is `true`) |
| `authored` edges, author agent → paper | the walk's step 3 | a paper or agent endpoint contributes `public` to the meet; 120's `epigraph_edges_tenancy` keeps such structural edges `('public', world)` |
| `processed_by` edge, paper → ingesting agent, `properties.pipeline` | `EdgeRepository::create_processed_by_stamp_if_absent_signed_conn` | same as `authored` |
| `asserts` edge, paper → an already-PUBLIC claim the walk converged onto | the walk, for every atom whose content already exists | both endpoints public, so the meet is public |
| the `doi:<doi>` label on such a converged public claim, when the agent may write it | `label_resolved_claim` | the claim is public |

So anyone can learn that a document exists, its title, DOI and journal, who wrote it, which agent
ingested it and with which pipeline, when, and which already-public statements it asserts.

## 2. Reads that disclose it

* MCP `check_already_ingested`: `find_paper_by_document_key` and
  `PaperRepository::processed_by_pipelines_in_family`. An outsider gets `already_ingested: true`
  and the `paper_id` for a document only a team may read.
* MCP `query_paper` (`tools/paper_queries.rs`): the paper row, `list_authors`, and the claim
  counts (`count_asserted_claims`, `count_claims_by_doi_label`, which already go through the
  viewer for claims).
* REST `GET /api/v1/papers` (`routes/papers.rs::list_papers`) and `POST /api/v1/papers`.
* Joins onto `papers` in `claim_context.rs`, `ego.rs`, `method.rs`, `claim.rs`, MCP `recall.rs`,
  and the engine's `edge_factor.rs` and `matching/source_key.rs`. These return paper metadata
  next to claims the viewer can read, and some may surface a paper with none.
* Any graph read that walks `authored` or `processed_by` edges (`get_neighborhood`, `traverse`).

## 3. The design question to settle first: one DOI, two tenants

`papers` is keyed on the canonical document key, and `get_or_create` converges every ingest of a
DOI onto one row, which is how two sources corroborate. Under tenancy, team A and team B may both
ingest the same DOI privately, or one privately and one publicly. Options:

1. **One row, widest wins.** The row is public if any ingest of it was public, else owned by the
   first team. A second team's private ingest reveals nothing new, but the first team's ingest is
   visible to the second team as an existing row (the dedup probe sees it). This leaks less than
   today, but does not stop it.
2. **One row per tenant.** Key `papers` on `(document key, owner_group_id)`. No cross-tenant
   disclosure. Cross-source matching and `check_already_ingested` become per tenant, and a
   publicize of the claims must also publicize or merge the paper row.
3. **Public bibliographic row, scoped stamps.** Accept that title, DOI and journal are public
   bibliographic facts (they are, for a published paper), and scope only what says *this
   tenant ingested it*: the `processed_by` and `authored` edges, the author agents, and the
   `asserts` edges onto converged public claims (with their `doi:` labels). This is wrong for
   an unpublished or internal document, whose title is itself confidential.

Option 2 is the only one that makes a confidential ingest safe. It is also the largest. The
operator should choose before any migration is written.

## 4. Migration shape (for option 2)

* `papers`: add `visibility` and `owner_group_id` with the claims' vocabulary, backfill every
  existing row to `('public', world)` (today's behaviour), then `ENABLE` and `FORCE ROW LEVEL
  SECURITY` with a 077-style `papers_tenancy` policy: read where public or the owner group is in
  the viewer's read set; write where the owner group is in the writable set.
* Replace the unique key on the document key with `(document key, owner_group_id)`, and make
  `get_or_create` take the `TenancyDecl` the ingest resolved.
* Apply the existing guards to the new columns: 074 `*_block_widening` (group → public only
  through `epigraph_publicize_claims`, extended to the paper row), 115 `*_owner_immutable`.
* Move `ensure_paper_node` into the ingest's stamped transaction, so the paper row is written
  with the same viewer and declaration as the claims.
* Edges: give `paper` an entry in `epigraph_node_tenancy`, so `authored`, `processed_by` and
  `asserts` take the meet with the paper row instead of `('public', world)`. That also scopes
  an `asserts` edge onto a converged public claim: its meet becomes the paper's tenancy.
* Labels: `label_resolved_claim` must not add `doi:<doi>` to a public claim for a non-public
  ingest (or the label must move to the scoped edge).
* Author agents: keep them public as identities (an author's name is not tenant data), but
  their `authored` edges to a scoped paper take the paper's tenancy through the meet above.
* `epigraph_publicize_claims` / `epigraph_share_claims_with_team`: when every claim a paper
  asserts has been published, offer the paper row the same act (or do it in the same call).
* An undo runbook in `docs/runbooks/`, as for 206.

## 5. Tests

On the app role (`ScopedPool::connect_downgraded_for_tests(.., "epigraph_app")`):

* A team ingest: a non-member's `check_already_ingested` returns `already_ingested: false` and
  no `paper_id`; its `query_paper`, `GET /api/v1/papers` and `get_neighborhood` from the author
  agent show no row and no `authored` / `processed_by` edge. A member sees all of them.
* A private ingest: only the home group reads the paper row.
* A team ingest whose atom converges onto an existing public claim: a non-member sees neither
  the `asserts` edge from the paper nor a `doi:` label on that claim.
* The same DOI ingested by two teams: two rows, neither visible to the other team; each team's
  `check_already_ingested` answers for its own row only.
* A public ingest behaves byte for byte as today (row, edges, dedup, `check_already_ingested`).
* Existing rows after the backfill are public, and every existing ingest test still passes.
* The guards: a non-admin cannot widen a paper row; the owner cannot be changed by a plain
  UPDATE.
* A mutation probe for each read path: drop the policy (or bind the row public) and the
  non-member assertions go red.

## 6. What migration 246 implemented (option 2, papers)

* `papers.visibility` and `papers.owner_group_id` in 183's tier-A shape (no default; 074's
  `papers_require_tenancy`; 115's owner guard plus a visibility guard, so only a maintenance
  session re-tenants a row), every existing row backfilled to `('public', world)`, and ENABLEd +
  FORCEd row security (read: public or a group in the read set; insert: a group the session
  writes; update: a readable row; no application delete; 126-style elevated write refusals).
* One row per document per SCOPE: 001's `UNIQUE (doi)` is replaced by a unique index on
  `(doi, CASE WHEN visibility = 'public' THEN world ELSE owner_group_id END)`. Every public
  ingest of a document converges on its one public row, whoever owns it (corroboration and a
  public ingest behave as before); each group's private ingest gets its own row, and neither
  group can see or collide with the other's. `PaperRepository::get_or_create` takes the
  ingest's `TenancyDecl` and matches the declared scope, not merely what the session can see.
* `epigraph_node_tenancy` has a `paper` arm and `epigraph_propagate_tenancy` meets a paper
  endpoint with its own row (219's shape), so `authored`, `processed_by` and `asserts` edges
  onto a group paper are group edges, including `asserts` onto a converged public claim.
* Writers: the MCP ingest walks (`do_ingest_document`, `do_ingest_document_spine`, and the
  detached walk of the queued entry points) write the row on the ingesting agent's stamped
  transaction with the resolved declaration, inside the walk, so a failed walk leaves no row
  (backlog b995f117; the queued entry points only read it, `PaperRepository::planned`);
  `POST /api/v1/papers` registers a public row owned by the caller's home group on the caller's
  stamped transaction.
* Ids: a new PUBLIC row's id is derived from the document key (`public_paper_id`, a UUIDv5 of
  the canonical key), so a queued ingest can announce it before its walk commits; a group's
  PRIVATE copy gets a random id, never one computable from the key (a private copy cannot share
  the public row's primary key, and a derivable id would let anyone name a group's copy and probe
  whether it exists). A row written before this keeps its random id.
* Readers: `check_already_ingested` (both arms), `query_paper` and the ingest preflight read
  the rows on the caller's stamped connection (`PaperRepository::visible_by_document_key`), so a
  document another group ingested privately answers exactly as an unknown one; `GET
  /api/v1/papers` already read on the caller's stamp and is now filtered by the row security.
* Undo: `docs/runbooks/246-undo.sql` (refuses while any paper is private or a key has two rows).

## 7. Author nodes (migration 405) and what remains (backlog 34864fb5)

### What migration 405 implemented (items 2, 3, 4, 5 and the agent part of 8)

* `agents.scope_group_id`: the owning group of a GROUP author node, NULL for every other agent
  (every principal, OAuth-derived, registered humans, system agents, operated agents, and every
  public author node stays an instance-wide identity). A CHECK lets only a name-derived author
  node (key kind `seed-derived`, with a scoped name key, owned by a real group) be scoped, so no
  principal can ever be privatized, and the application role cannot UPDATE the column. `agents`
  stays tier B: not the tier-A `visibility` / `owner_group_id` pair, whose machinery (074's
  no-default rule, a FORCE, the backfill ledger) the OAuth mint definers cannot meet without being
  restated.
* Tenant-scoped names: 001's `UNIQUE (public_key)` is unchanged. A group's node for a name keeps
  the name-derived key in `agents.scoped_name_key` (unique per group); its `public_key` is
  a freshly generated non-verifier, so nobody can compute it from the name and probe, by a key
  collision, whether a group holds a private author of that name.
* Row security: 077's `agents_identity USING (true)` reads an unscoped agent as before and a
  scoped one only through the session's read groups (or a maintenance / definer session); a
  scoped row is inserted only for a group the session writes. The mint and `Viewer::resolve` read
  principals, which are unscoped, on their definer paths as before.
* `epigraph_node_tenancy` has an `agent` arm for a scoped node and `epigraph_propagate_tenancy`
  meets a scoped `agent` endpoint with its group, so `authored` and `asserts` edges from a group node are the group's
  (owned by it, so retractable by its writers) and keep the group as an owner when their claim is
  re-tenanted.
* The MCP document walk (`tools::ingest_authors`) writes a `team` or `private` ingest's
  name-only authors as the owning group's own node for each name, on the walk's stamped
  transaction, never the public node; a public ingest is unchanged. No `agent.registered` event
  is published for a group node (the event log is listed to every reader).
* The workflow ingest (`epigraph-ingest-executor`) does the same for a group plan's authors, and
  finds the same node a document of that group does. A claim the group already credits to the
  public node of the name keeps it, that claim only; the plan's other claims, public ones it
  reuses included, have the group's node.
* `POST /api/v1/claims/:id/provenance` gives a group claim's affiliation the group's own
  organization node, and a public claim's the public one. It creates no author: it accepts only an
  existing agent the caller is or operates. An affiliation written on a public organization node
  before this stays there when the claim's provenance is posted again.
* Reads: `find_agent`, `get_agent`, `GET /api/v1/agents/search` and `GET /api/v1/agents/:id`
  already read on the caller's stamped connection, so a stranger finds nothing and gets the
  unknown-id answer; `GET /api/v1/agents` now lists and counts on it too. A member's card reads
  the group node as `kind: ingest_author`.
* Undo: `docs/runbooks/405-undo.sql` (refuses while any group author node exists).

The `doi:<doi>` label (section 4) and the converged `asserts` edge (section 1's last two rows)
no longer arise for a new document: since backlog 8f56a641 a `team` or `private` ingest writes
its claims under scope-derived ids, so it does not converge onto another scope's public atom. The
one exception is a re-ingest of a document whose pre-246 ingest already converged onto public
rows (`ingest_plan_for_scope`'s public-twin adoption): those rows already carry that document's
`doi:` label and edge, so the re-ingest discloses nothing new.

### Papers: widening, merging and narrowing

Handled separately under the same backlog item (its paper half, the sibling wave's migration 406),
with no change to the agents table or the node-tenancy functions: `epigraph_publicize_claims` /
`epigraph_share_claims_with_team` widen a group paper or merge it into the target scope's row on
equal document key (re-point the edges, keep every ingest's provenance, a `merged_into`
redirect, an audited and revertible event), and a maintenance re-tenant privatizes a public
paper only while no other group's claim or edge references it. Until that lands, a publicized
claim's `asserts` edge from a group paper stays the group's, and an application session cannot
privatize a public paper at all (246's visibility guard).

Since migration 474 the number `narrow_claims` reports for a claim that leaves public
(`epigraph_narrowing_readers_losing`, 396) counts the agents every reader can read: a group's
author nodes read nothing and are not in it.

### Still open

* Author nodes on widening: done by migration 476, section 8. The narrowing rule for a public
  author node is a separate part of the same backlog item (section 8's table).
* Other writers of author nodes: done. A group's workflow ingest credits the group's own nodes,
  and `POST /api/v1/claims/:id/provenance` gives a group claim's organization the group's own
  node (section 8's table).
* The operator CLI's meet replicas were not re-checked against a scoped author node:
  `operator regroup` reads tier-A endpoint rows by type and any other endpoint through
  `epigraph_node_tenancy` (which has the arm); `tenancy_backfill`'s edge checks
  (`MET_ENDPOINTS`, `settle_world_edges_with_private_endpoints`) meet endpoint rows by type with
  no agent arm; they only narrow, so they make no edge public. (Migrations 368's and 406's edge
  followers did the same until migration 475, which has both read `epigraph_node_tenancy`.)
* Author nodes that earlier non-public ingests created stay public (405 re-scopes nothing) until
  `epigraph-operator scope-authors` gives them to their group: it takes the nodes that only one
  group's rows name, and lists and leaves the others (migration 475's guard holds the same rule).
* Engine reads of `papers` (`edge_factor.rs`, `matching/source_key.rs`) run under the session
  they are given, so on an unstamped pool a group paper is invisible to them.

## 8. Author nodes: widening, merging, narrowing (backlog 34864fb5)

The rest of the item is built as five changes, each a pull request of its own. Those with a
migration have an entry in `migrations/README.md`; a migration not listed there is not merged yet.

| Part | What it does |
|---|---|
| Migration 474 | The estimate a narrowing previews counts instance-wide identities only, not group author nodes |
| The two other writers | A group's workflow ingest and a group claim's provenance write the group's own author and organization nodes |
| Migration 475 | A public author node may be narrowed only while nothing outside the target group names it; its edges follow |
| Merged paper ids | `get_neighborhood`, `traverse` and the countersign route resolve the id of a merged paper |
| Migration 476 | An author node follows its claims and documents on publicize and share; ORCID merge, redirect, revert (below) |
| Migration 516 | Taking such an act back takes the author node back too, unless something else names it (below) |

### What 476 does

`publicize_claims` and `share_claims_with_team` move the claims, then the documents (406), then
the authors, in one transaction. The authors considered are the source groups' nodes with an
`asserts` edge to a moved claim or an `authored` edge to a moved document. Each gets one outcome:

| Outcome | When |
|---|---|
| `merged` | the target scope has a node with the same recorded ORCID, on work the caller can read; or the node was merged before, and a later write to it now follows |
| `widened` | it has neither that ORCID nor that name; the node itself changes scope |
| `kept` | anything else, with `why`: `name_match`, `kept_distinct`, `narrower_reference`, `principal`, `organisation`, `conflicting_orcid`, `author_replacement`, `identity_held`, `declared_edge` |

* **The ORCID** is the one an ingest recorded on the node's `authored` edge. The `orcid` an agent
  states about itself is not read. A document ingested before that record existed has no ORCID
  here, so its authors can match by name only and are never merged automatically; on a share the
  team's node with the same key is then a `name_match` too, since a key does not say whether it was
  made from an ORCID or from a name.
* **Only what the caller can read, or the groups the claims leave, counts.** An ORCID recorded
  only on another group's private work joins nothing, as in the ingest's look-up, so a second
  public node of one author can appear. No act merges two public nodes; a person can (migration
  517, below).
  Whatever stops the other node from taking a merge is one reason, `identity_held`.
* **Only authorships open.** An `asserts`, `authored` or `ATTRIBUTED_TO` edge (in any case) with a
  claim or a document takes the narrower of its two ends' readers; an `AFFILIATED_WITH` edge does so
  only when its organization passes the rule below; every other edge keeps its readers. The answer
  lists each edge that opened (`edges_opened`).
* **A name match changes nothing.** Both nodes stay as they are, and the published claim shows no
  author to a reader outside the group until a person merges the two.
* **A document stays private while one of its claims is** (406). Its authors are named all the
  same once one claim is published: the claim's own `asserts` edge names them. The document's
  `authored` edges stay the group's.
* **Share** moves an author only when everything its node touches, its organizations aside, is
  readable by the team; otherwise it is `narrower_reference`.
* **An organization** (label `organization`) that one of these authors, or anyone credited on a
  moved claim, is affiliated with follows after the authors, its `AFFILIATED_WITH` edges with it.
  It is widened in place and never merged; the target scope's node of its name is a `name_match`.
  The affiliation does not record which claim it came with, so on both acts the organization
  stays, as `narrower_reference`, until everyone affiliated with it, and every claim and document
  they are credited on, is readable in the target. An organization listed as an author itself is
  `organisation`. The affiliation edge waits with it, also when the organization is public
  already; a later act on the claim it came with does not look at it again.
* **Undoing the act** (`narrow_claims`) takes the authors and organizations it opened back
  (migration 516, next section).

### Taking the act back (migration 516)

`narrow_claims` takes the claims back, and with them each author or organization node that a
publicize or share had taken out of that group. Its answer lists each one; `dry_run: true`, without a
`reason`, gives the same answer and changes nothing.

| Outcome | When |
|---|---|
| `hidden` | nothing else names it to the audience the claims left; the node is back in its group, under the key the group's ingest finds it by |
| `kept`, `still_named` | something else does: another public (or team) claim, a document, another group's work (also where only that group reads it), a link to a person, or another group's node merged into it. The answer does not say which |
| `kept`, `principal` | it has become a person's or an agent's record |

* **A document goes back with its claims** (migration 570) when the act had opened it. Its answer is
  in `documents`: `returned`, or `kept` with `still_referenced` (another public claim of it,
  somebody else's link, ingest or merged copy, or a link with an agent that is not a credit) or `newer_copy` (the group stored the document again
  since). The authors only the document lists go back with it. While it stays, it goes on naming its
  authors, so they are `still_named`. Stay, and are not listed: a document that was public from the
  start, one that was merged into another group's row, and one opened before 570 was applied.
* **A node that was public from the start is not touched** and not listed, whoever's claims named it;
  nor is one that an act opened before 516 was applied. `scope-authors` can put that one back.
* **An author and its organization do not keep each other.** The affiliation the act opened closes
  with the author. The organization stays while such an author is still credited on public work of
  the group (after a share, on the team's work), and otherwise goes back, also when the author is a
  person and public.
* **Merges stay merged**, and kept-distinct marks stay. A node goes back with everything merged into
  it when all of that came from the same group, and a later revert works as before.
* **What was kept is not looked at again** when the last other thing that names it is itself hidden
  or removed, unless that too is a claim taken back from the same group. Publicizing the claim again
  and taking it back asks again.
* **An administrator's narrowing** (`restrict-claims`, a visibility plan) moves no author;
  `scope-authors` does.
* A node published before 516 returns under a key of its own, since the group's was not kept, and
  only when its act left a single group. The group's next ingest of that author on another document
  then makes a second node.

### Merge, redirect, revert

* The merged row stays in its group under a retired key, so the group's next private ingest makes
  a fresh node. `find_agent` leaves the merged row out; `get_agent` and `GET /api/v1/agents/:id`
  answer its id with the node it was merged into, for a caller who may read both, and as an
  unknown id for anyone else who cannot read the merged row. `get_neighborhood` and `traverse`
  start at that node in the same case (`resolved_from` is the id asked for).
* An authorship of a claim or a document that both nodes had is closed on the merged side, unless
  the two differ in what they say (`replaces_author`, a pending countersignature). Every other
  relation, such as an affiliation, is kept beside the one it resembles, since the two may differ
  in their dates (migration 503). An edge between the two nodes is retired. The merge's record
  lists what it closed, and the revert restores that.
* The reason of a merge and of a revert is a code (`epigraph_author_merge_reasons`, migration
  503), so the merge's record and the events `author.merged` and `author.merge_reverted` hold no
  free text about a person. A merge made by an act is `same_orcid`; a person may give that code
  only where an ingest recorded the same ORCID on both records. A merge of papers (406) and its
  undo have a list of their own since migration 517 (`epigraph_paper_merge_reasons`): the merge an
  act makes is `same_document_key`. The acts themselves still take a text, which their own events
  (`author.widened`, `paper.widened`) hold.
* **Two public nodes** can be merged by a person (`merge-authors`, migration 517) when a public
  document records the same ORCID on each; otherwise `AGM07`. An ORCID that only a private document
  records is not enough, since everybody sees the merge, nor is a value without an ORCID's form and
  check digit. The dry run lists the documents and writers that give each ORCID. The merged row
  stays public as it was, and the ingest finds the surviving node, because the authorships that
  record the ORCID are there. The merge and an ingest that may credit that author, by ORCID, by
  name or by `agent_id`, wait for each other (`IngestAuthorRepository::hold_identities_conn`), so no
  credit lands on the merged node. An `agent_id` that was merged away names the survivor. The undo
  keeps the pair distinct, and the survivor from every other public node of that ORCID.
* `epigraph_revert_agent_merge(merge id, code)`, maintenance only, puts every recorded row back.
  Edges written to the surviving node after the merge stay with it. If the group has ingested the
  same author again since, the newer node keeps the identity and the reverted one returns without
  it (`identity_not_restored`). An ingest record that changed since the merge gets back only what
  the merge replaced in it, without its old signature, and is listed in `records_left`.
* Merges into one node can be reverted in any order (a merge into a node that was itself merged on
  is reverted after the later one, `AGM04`). Two merged records may both have been credited on one
  work, and then only one edge is in force on the survivor. When the revert takes that edge away
  while a record merged later is still there, it reopens one edge which that later merge had
  closed, so the survivor keeps one credit, and lists it in `reopened_for_survivor` (edge, merge,
  record, and the edge it stands in for). A retracted authorship is not given back. One rare limit:
  if the readers of two closed edges have come to differ, the revert prefers the one with the same
  readers as the edge it takes away; when that is the later one, reverting its merge too leaves the
  survivor without the credit, though the earlier record is still merged. Reverting that merge as
  well restores everything.
* When a publicize or a share merges two rows of one document, it closes a credit that the other
  row already had. If an author merge had put both on one survivor, undoing it reopens such a
  credit for the record that is left without it: the survivor (`paper_merge_id` in
  `reopened_for_survivor`) or the record that comes back (counted in `edges_reopened`), migration
  517. The same holds for a credit an ingest wrote late to a record merged earlier. One that repeated a retracted credit stays closed.
* A link to a person (371) follows the same rule. The link of a record merged later moves to the
  survivor when the revert takes the survivor's away (`links_for_survivor`), and goes back with
  that record's own revert. After a chain of merges each revert hands the link one step back
  (`merge_links_renewed` names the merge records that follow the new link).
* Reverting a merge that a share made does not undo the share: the claim and the document stay the
  team's, so the record's edges to them keep the team as co-owner, and a reader then needs both
  groups.
* The reverted pair is kept distinct, and so is every other node of the group that is the same
  author, by the merge's ORCID or by a key of a node the reverted one had absorbed: no later act
  merges them, directly or through a third node. One that was merged into the same survivor before
  the revert stays merged and is listed (`newer_still_merged`). A re-ingest of a document that
  already lists an author with that ORCID keeps that author.
* A person merges two nodes by naming both, also a kept-distinct pair:
  `epigraph-operator merge-authors --canonical <id> --duplicate <id> --reason <code>`, a dry run
  unless `--apply` is given. It is refused if an edge would become readable to someone new.
  Reverting it marks the pair again.

### Not built

* A match on ROR or on an agent id. An ingest's author entry carries neither.
* Public merge and revert verbs over MCP or REST. Both need the maintenance role.

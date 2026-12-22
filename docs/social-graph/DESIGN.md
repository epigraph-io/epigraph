# Social graph: person and organisation agents, relationship ties, and their privacy

**Status:** Design (backlog 7b766668), revised 2026-12-22 to apply the operator's rulings of
2026-12-19 on all fourteen sign-off points (section 12). Not implemented, and the build is on hold.
It binds no code until the sign-off ruling is recorded on 7b766668. Section 1 ("Today") describes
the schema as it is on `main`. Every other section is a proposal, and every name in it (table,
column, function, tool, route, refusal code) is provisional.

## 0. What this note decides, and what it does not

The parent item 4af84e07 asks for native support of friend-of-a-friend (FOAF) and related social
ontologies: people and organisations as first-class nodes, typed ties between them, and traversal
over those ties, with REST and MCP access. The approved order is: tenancy for papers and author
agents (34864fb5), then this note, then the discourse graph (the recorded-communications children,
for example d05ce451 and 73f2faec). The children of 4af84e07 stay blocked until this note is signed
and all of 34864fb5 is done (12.11).

Two rulings set the shape of everything below:

- **A tie is an `edges` row between two agents** (12.1), not a row in a table of its own.
- **The feature is an extension, developed outside the kernel**, as EpiScience is (12.1, 12.14).
  Section 2 says what that means when the ties themselves are kernel rows.

| Section | Topic | Backlog input |
|---|---|---|
| 2 | Placement: what the extension owns, what the kernel owns | 4af84e07 |
| 3 | Agent kinds: person and organisation nodes, author nodes, principals | 4e093f21, c83605cc, 34864fb5 |
| 4 | Ties as `edges` rows: typed, evidence-cited, time-bounded | 6607e20a |
| 5 | The relationship types, in the kernel's relation registry | 3999198e |
| 6 | Visibility and privacy: the six requirements | 1c02326b |
| 7 | External identifiers and merge | 8bd5bca8 |
| 8 | Erasure as a unit | 1c02326b (6) |
| 9 | Traversal scope | db724e4e |
| 10 | API surface (REST and MCP pairs), build order | 4af84e07, 37fe2d67 |
| 11 | Test plan | all |
| 12 | The rulings, where each is applied, and what is still open | |

Not covered: the discourse graph (conversations, messages, channel connectors, contact capture;
backlog faace229 and its children), the triple index (33a7341c, resolved separately), and any
data migration of existing claims into ties beyond the acceptance fixture of 37fe2d67.

Examples in this note use placeholders (person A, person B, organisation O, groups G and H). A
social graph is personal data about people who are not users of the instance; nothing in this
repository, the extension's repository, their tests or their fixtures names a real person.

## 1. Today (measured on `main` at 3bf12eaa1, 2026-12-22)

| Fact | Where |
|---|---|
| People exist only as `agents` rows. A third party becomes one only as a side effect of a document ingest (`ingest_author`, a name-derived `seed-derived` key, migration 230), or as an organisation agent the provenance route creates for an affiliation (`AFFILIATED_WITH`, `routes/provenance.rs`). | 001, 230 |
| `agents.agent_type` defaults to `'human'` and is not evidence of anything; `find_agent` / `get_agent` derive `kind` from evidence (`repos/agent_lookup.rs`), so no node can be typed person or organisation today. | 001, `agent_lookup.rs` |
| `agents` is tier B (069's `tenancy_exempt`). Migration 405 added `agents.scope_group_id` and `scoped_name_key`: a team or private ingest writes its name-only authors as its own group's node, readable only through that group. The CHECK `agents_scoped_row_is_an_author_node` admits a scoped row only when its `key_kind` is `seed-derived` and it is owned by a real group. The CHECK keys on the key kind, not on what kind of agent the row is: 230 also gives some principals a `seed-derived` key (the legacy workflow-ingest system agent, the unkeyed LLM identities), and the CHECK alone would admit them scoped. What keeps every principal (OAuth-derived, registered human, system agent, operated agent) unscoped and world-readable is that no principal writer sets `scope_group_id`, and 118-style column grants. | 230, 405 |
| Still open under 34864fb5 (`docs/tenancy/papers-tenancy-followup.md` section 7, "Still open"): a group author node is not widened or merged when its claims are publicized or shared; the narrowing rule for a public author node; two other writers (the workflow ingest executor and `POST /api/v1/claims/:id/provenance`) still write public author rows; author nodes from earlier non-public ingests stay public. Papers are widened, merged and narrowed by 406. | 405, 406 |
| An edge between two agents is a row in `edges` with `source_type = target_type = 'agent'`. `epigraph_edges_tenancy` (last restated in 413) answers an unscoped agent as a public endpoint, so a tie between two unscoped agents lands `('public', world)`: public, and owned by the memberless world group, so no application session can retract it. 120's writer-owner arm covers a claim, evidence or synthesis source with a claim or evidence target only, and 413's source-owned arm workflow edges only. A tie is narrower only when its writer binds `('group', H)` at insert. Such rows already exist: `POST /api/v1/claims/:id/provenance` writes `ATTRIBUTED_TO`, `AUTHORED`, `AFFILIATED_WITH` (author to an organisation agent it creates) and `WAS_ASSOCIATED_WITH`, each with an agent endpoint and so world-owned (its module doc says neither the claim's owner nor the writer could take one back). | 120, 413, `routes/provenance.rs` |
| A declared group is kept and recorded (`declared_owner_group_id`, 260) only when BOTH endpoints are public. With one endpoint scoped to G, `epigraph_edges_tenancy` stamps the row `('group', G)` whatever was declared, and records no declaration. 284 and 413 let a re-meet only narrow a DECLARED edge; an undeclared one follows its endpoints. So an edge declared private to G on a node scoped to G goes public when that node is widened. A fix for this is under way as a separate change. | 260, 284, 413 |
| `edges.visibility` is not frozen the way its owner columns are: a writer of the owning group can set it to public with a plain UPDATE (319's header). | 120, 319 |
| `POST /api/v1/edges` accepts these agent-to-agent names (`VALID_RELATIONSHIPS`): `AFFILIATED_WITH`, `EMPLOYED_BY`, `MEMBER_OF`, `OPERATED_BY`, `MANUFACTURED_BY`. `canonical_relationship` folds case for claim relations only, so `EMPLOYED_BY` and `employed_by` are two relations to a writer, while some readers compare `lower(relationship)` and see one. `OPERATED_BY` records which human runs an agent, and 319 guards the role-projection edges: neither is a social tie. | `routes/edges.rs`, `core/edge.rs`, 319 |
| The HTTP edge routes publish `edge.added`, `edge.updated` and `edge.deleted` events that carry the source id, target id and relationship. The event list hides an event only when it names a CLAIM the viewer cannot read, so an event about a private agent-to-agent edge is listed to every reader. The repository-layer inserts (`EdgeRepository::create*`) publish none. A fix for this is under way as a separate change. | `routes/edges.rs`, `EventRepository::list_query` |
| No unique index covers an edge's (source, target, relationship) any more; `create_symmetric_if_absent*` checks with `NOT EXISTS`, without a lock. `edges_no_self_loop` refuses a self-tie. A factor is minted only for an edge between two claims, so an agent-to-agent edge has none. An edge signature covers `properties`, not `valid_to`. | 001, 017, 018, `edge.rs`, `edge_signature.rs` |
| An edge whose endpoints sit in two different groups is co-owned (072): readable only by a viewer in both groups. Two owners is the most the edge row can express. | 072 |
| `edges.valid_from` / `valid_to` mean record validity: `valid_to` set means the edge is retired (`patch_edge`; 423 reads an edge as current while `valid_to IS NULL`). | 001, 423 |
| `relation_registry` (416) mirrors `epigraph_core::relation_registry::REGISTRY`: per edge relationship, endpoint entity types, whether it moves belief, its PROV-O term. It has no direction, symmetry or inverse column, and no social relation is registered; that `contradicts` and `corroborates` are symmetric is a separate Rust constant (`SYMMETRIC_CLAIM_RELATIONSHIPS`). An unregistered name is unconstrained. 438 registered `CORROBORATED` as act-only: described there, and refused by every generic writer. | 416, 438 |
| `external_identifiers` (423) is the crosswalk for claims, edges and papers (`record_kind`). Its unique index `external_identifiers_current_key` is `(record_group_id, scheme, external_id) WHERE is_current`, across every record kind: one current record per identity per owner group, whatever kind of record holds it. Agents are not a record kind. `agents.orcid` and `agents.ror_id` are format-checked columns from 001. | 001, 423 |
| `agent_identity_links` (371) is the only record that two agents are the same person: an audited, reversible side link from an ingest author record to a registered human, with no edge rewrite. Only an administrator writes one; a live link is shown to a viewer who may see the human named and may read both sides. It refuses DELETE. | 371 |
| `match_candidates` (036) and its tools (`find_cross_source_matches`, `decide_match_candidate`) hold CLAIM pairs for a human to decide: `claim_a` / `claim_b` are foreign keys to `claims`, so the table cannot hold an agent pair. It has no row security and no tenancy columns (069 lists it as PENDING: the pair alone is a near-duplicate oracle over the private corpus); `repos/match_candidate.rs` hides a pair only by joining both claims' visibility. 118 revokes DELETE from the application role ("no statement in this repository deletes a candidate"). 417 adds a candidate state (`candidate`, `committed`, `rejected`) to claims and edges. | 036, 069, 118, 417 |
| Nothing erases an agent and its edges as a unit. `provenance_log` (001, 421) and `agent_identity_links` (371) refuse DELETE; `agent_state_history` is append-only for the application role (118); security events are append-only. Besides `display_name`, `properties`, `orcid` and `ror_id`, an `agents` row carries `labels`, `metadata` and `state_reason` (001). | 001, 118, 371, 421 |
| Creating an agent through the shared insert path (`repos/agent.rs`, `registered`) publishes an `agent.registered` event whose payload carries `display_name`. The `events` table has no row security and is listed to every reader, and it is append-only for the application role (189; only the maintenance role may delete). The one writer that skips the event is `create_group_author_conn` (405), for exactly that reason. | 189, 405, `repos/agent.rs` |
| 396's `epigraph_narrowing_readers_losing`, which `epigraph_narrow_claims` calls, estimates the audience a narrowing removes from `count(*)` over `public.agents`, read under its definer, so the estimate a caller sees depends on every row in `agents`, scoped or not (listed under "Still open" in `docs/tenancy/papers-tenancy-followup.md`). | 396 |
| `traverse` and `get_neighborhood` read a node of any type, an agent included, and return node and edge ids with no agent name; `traverse` follows outgoing edges only, and neither knows a relation's symmetry or inverse. The PROV-O export follows claim-to-claim edges only, so no agent-to-agent edge reaches it. The one hand-built network map in a deployment was stored as claim-to-claim edges with the tie in free-form properties, because no agent-to-agent writer existed. | `mcp/tools/graph.rs`, `export/prov.rs`, db724e4e |
| The human identity visibility design (`docs/superpowers/specs/2026-11-24-human-identity-visibility-design.md`) decides when a registered human's NAME is shown to a viewer; an unnamed human reads exactly as a nameless service principal (its section 5, the indistinguishability contract): `display_name` is a placeholder, `kind` is `unknown`, and the id is not withheld. | 309-339 |
| EpiScience is the reference extension: its own repository, migration ledger and version range in the same database; a versioned contract naming the kernel objects it may use, asserted by its migrations; no DDL, DML or grant on kernel tables from its migrations; kernel rows written only through the kernel's Rust repository functions; its own HTTP server, and an MCP server mounted through `EPIGRAPH_MCP_EXTENSIONS` with its own `scope=` and `prefix=`. | `epigraph-mcp/src/federation/`, the federation gateway spec |

## 2. Placement: an extension, over kernel edges

The rulings ask for two things that pull apart: the feature stays outside the kernel (12.1, 12.14),
and its ties are kernel `edges` rows whose types are in the kernel's relation registry (12.1, 12.5).
They fit together if the line is drawn between a *row's guard* and the *feature's behaviour*. A
kernel row must be guarded by the kernel, because every kernel reader sees it. What the row means,
who may create it and how it is traversed belong to the extension.

### 2.1 What the extension owns

Its own repository, on EpiScience's pattern (section 1): its own migration ledger, contract
assertion, HTTP server, and MCP server mounted through the gateway. It adds nothing to the kernel's
`SCOPE_MAP`. It owns:

- the verbs: create a person or organisation, write, end, correct and retire a tie, find and decide
  match candidates, erase; and all their validation and refusal codes;
- the tables that hold no kernel row: `agent_match_candidates` (7.3), and the per-group enablement
  record for sensitive types (5.3);
- the three social reads (section 9);
- the email-identifier secret (7.1), and the acceptance fixture (37fe2d67).

It writes `agents`, `edges` and `external_identifiers` rows only through kernel Rust functions on the
caller's stamped connection, never by SQL of its own.

### 2.2 What the kernel needs

Each item is a rule about kernel rows, stated without reference to the social graph. The third
column is its reason if the extension is never built. By the operator's rule that the kernel is
never gated on a feature, each lands (or not) on that reason alone; the extension waits for them,
never the reverse. The one exception is the social rows of K1: they are the feature's, and are in
the kernel's registry because ruling 12.5 puts them there.

| | Kernel change | Reason without this feature |
|---|---|---|
| K1 | `relation_registry` and `REGISTRY` gain descriptive columns (5.1), and rows for the relationship types | symmetry is a second hand-kept list today; readers cannot ask a relation's inverse |
| K2 | a declared group on an edge is always recorded, and never widened by a re-meet or a plain UPDATE; a registered relation can require a declaration | 260's promise that a declared edge is not widened fails when an endpoint is scoped (section 1) |
| K3 | `edge_evidence`, and a read rule that hides an edge citing evidence the viewer cannot read (6.2) | an edge can cite its evidence only in free-form `properties` today, and nothing bounds it by that evidence |
| K4 | `agents.subject_kind`, with 405's CHECK restated (3.2) | the provenance route already creates organisations that no reader can tell from people |
| K5 | `external_identifiers` gains the kind `agent`; `find_agent` takes an external id (7.1) | `agents.orcid` and `ror_id` are not in the crosswalk, so authors are matched by name |
| K6 | agent merge, revert and erase functions over kernel rows (7.2, section 8) | duplicate author nodes exist now, and nothing erases an agent |
| K7 | 396's audience estimate leaves out scoped agents (6.3) | it already counts other groups' scoped author nodes |
| K8 | an agent-to-agent edge event is listed only to a viewer who may read the edge | the event list already leaks private agent edges (section 1) |

K3 and K4 are the two whose independent reason is weakest: without the social graph, little would
use them yet. If the operator judges either to be a kernel mechanism built for one feature, the
fallbacks are: for K3, the extension enforces the evidence rule in its own reads only, and the
kernel readers (`traverse`, `get_neighborhood`, the edge list) then show a tie to a group member
who cannot read its evidence; for K4, the extension keeps the kind in a table of its own, and
`get_agent` cannot report it. This note proposes the kernel form of both (section 12, open question 1).

## 3. Agent kinds

### 3.1 The kinds

| Kind | What it is | Created by | Scope |
|---|---|---|---|
| principal | a registered human, an OAuth client agent, a system agent, an operated agent | the mint and registration paths | always unscoped (no principal writer sets a scope; section 1); naming governed by the human identity visibility design |
| ingest author | a document's named author, created by an ingest | the ingest walk | the ingest's scope (405): public for a public ingest, the group's own node otherwise |
| provenance organisation | an affiliation named in a `POST /api/v1/claims/:id/provenance` call | that route, with an `AFFILIATED_WITH` edge from the author | unscoped; world-owned edges (section 1). It has no `subject_kind` |
| **person** (new) | a person recorded for the social graph, usually a third party | the extension's `create_person_agent` (4e093f21) | scoped to its owning group (6.1); unscoped only by widening |
| **organisation** (new) | a company, fund, lab, university, agency | the extension's `create_organization_agent` (c83605cc) | as person |

A person or organisation node is a row in `agents`, not a new table: the authored-by, provenance and
identity-link machinery all key on `agents.id`, `edges` needs an agent at each end, and the ingest
author node of the same person must be mergeable into it (section 7) without a cross-table re-point.

### 3.2 How a person node is marked and scoped

A new column `agents.subject_kind` (`'person'` or `'organization'`, NULL for every other agent) is
written only by the kernel function the two create verbs call, and by merge, never by
`POST /api/v1/agents`. `agent_lookup.rs` derives `kind: person` / `kind: organization` from it. It
is evidence in the sense `agent_lookup.rs` requires, because no other writer can set it (column
grants, as 118 does for the tenancy columns). `agent_type` stays as it is and is not read. An
organisation node also carries `org_kind` (company, fund, lab, university, agency, other) in
`properties` under the allow-list of 6.5.

A scoped person node has the shape of 405's scoped author node: `scope_group_id` names the owning
group, and `public_key` is the public half of a fresh keypair whose secret is discarded
(`seed-derived`, not a verifier). One change to 405 is needed. A person node has no
`scoped_name_key`: two people of one name in one group are two nodes, and a person node is found
again by an external identifier or its id, never by name. So `agents_scoped_name_key_shape` (scope
and name key set together) becomes: a scoped row holds exactly one of `scoped_name_key` (an author
node) or `subject_kind` (a person or organisation node). This also tightens 405, whose CHECK keys on
the key kind alone: a `seed-derived` principal given a scope would be refused by the schema, not only
by the absence of a writer.

Row security and `epigraph_node_tenancy`'s `agent` arm then work unchanged for a scoped person node.

### 3.3 Relation to author nodes and principals

- A person node and an ingest author node for the same human are different rows until someone
  merges them (section 7). The ingest path never creates or edits a person node, and
  `create_person_agent` never writes `authored` or `asserts` edges (4e093f21). This is the
  "demonstrably separate" arm of 1c02326b (4).
- A person node may be LINKED to a principal (the human who is that person, once they sign in) by
  371's audited link, extended to accept a person node as the linked record. Linking never merges
  a principal and never rewrites edges (371's rule).

### 3.4 Any agent may be a tie endpoint

By ruling 12.3, either end of a tie may be any agent the caller can read: a person or organisation
node, an ingest author node, a provenance organisation, or a principal. A tie must not become a
second way to learn a registered human's name or that an account is a human, so:

- **Names.** Every read that returns a tie, in the extension or the kernel, shows each endpoint
  through the human identity visibility projection. An endpoint whose human the viewer may not name
  shows the same placeholder name and `kind: unknown` as anywhere else, with nothing to mark it. The
  id is shown, as that design does everywhere.
- **Kinds.** A type's endpoint kinds are checked against `subject_kind` only, and refuse only when a
  kind IS set and contradicts the type. An agent with no `subject_kind` is admitted at either end.
  The refusal never consults, or reveals, whether a principal is a human.
- **What this cannot hide.** The writer chooses the type and the evidence. A tie `employed_by` from
  a principal tells its readers that the writer takes that account for a person, and a cited claim
  may name them. Both are the writer's statement, visible only to readers of the tie; neither is a
  disclosure by the system. Ties are group-only in the first version (6.1), which bounds it to the
  owning group.
- **Consent.** The principal is not asked, and is not told: a tie about them is a group's private
  note, like a claim about them (section 12, open question 6). They may ask for its erasure (section 8).

## 4. Ties as `edges` rows

### 4.1 The row

| Column | Value for a tie |
|---|---|
| `source_type`, `target_type` | `'agent'` |
| `source_id`, `target_id` | the two agents (3.4). A symmetric type is stored in canonical order, the smaller uuid as source |
| `relationship` | the registered key (5.2), exactly as spelled there |
| `visibility`, `owner_group_id` | `('group', H)`, H the owning group (6.1), declared on every write. `co_owner_group_id` is NULL |
| `writer_group_id` | the author record that 120 stamps from the session. Never read to decide the owner |
| `valid_from`, `valid_to` | record validity, as for every edge: `valid_to` set means the row is retired |
| `properties.tie` | the tie's own fields (below), under one reserved key |
| `candidate_state` | 417's, unchanged |

`properties.tie` holds `holds_from`, `holds_to` (dates; absent means unknown or open), `precision`
(`day`, `month`, `year`), `role` (from the type's list), `confidence` (the writer's own, 0 to 1), and
the allow-listed keys of 6.5. It is JSON and not new `edges` columns because every edge would carry
the columns and only ties would use them; the edge's signature covers `properties`, so the interval
is signed; and the social reads filter on it after the indexed endpoint lookup. The cost is that the
database does not type it: the extension's writer validates it, including `holds_to >= holds_from`.

The evidence is in `edge_evidence (edge_id, claim_id)`, a kernel table (K3): `edge_id` cascades from
`edges`, and each row takes its edge's tenancy.

### 4.2 One writer

- The extension's `link_agents` is the only writer. The registry marks every social type as reserved
  (5.1), and every generic edge writer refuses a reserved name, as 438 does for `CORROBORATED`:
  `POST /api/v1/edges`, `PATCH` and `DELETE` on an existing edge, `patch_edge`, the batch and ingest
  writers. This is enforced once, in the shared repository layer, not per route. The extension writes
  through one dedicated repository function that accepts a reserved relation only with a declared
  group and evidence. The refusal also keeps ties out of the edge events and the patch diffs that the
  generic routes record.
- The database does not rely on that refusal. For a relation the registry marks so, a trigger on
  `edges` refuses an insert with no declared group (K2), and a deferred constraint trigger refuses a
  commit that leaves the edge with no evidence row (K3), whoever the writer is.
- The writer reads the stored row back and rolls back unless it is exactly `('group', H)` with no
  co-owner. An endpoint scoped to another group would otherwise re-home or co-own the row (section
  1), and 6.2 refuses that case before the insert.
- **Idempotent** on (owner, source, target, relationship, `holds_from`) among current rows. No unique
  index can express this (`holds_from` is in `properties`, and an extension adds no index to a kernel
  table), so the writer takes a transaction-scoped advisory lock on that tuple and then looks. Undated
  ties compare equal. A repeated write adds its evidence to the existing row.
- It publishes no edge event.

### 4.3 Ending, correcting, retiring

A tie that ended (a board seat that ended in a given year) has `holds_to` set and stays current. A
tie recorded in error is retired: `valid_to` set, with a reason. The two are never conflated.

A tie row's content is never edited in place. Setting `holds_to`, correcting a field or removing
evidence retires the row and writes a successor in the same transaction, naming the row it replaces.
So `as_of` can answer what was recorded at a time, and no signature is left covering content that has
changed. Adding evidence is the one in-place change: it can only narrow who reads the tie.

Only a writer of the owning group may do any of these (117's and 120's edge policies).

### 4.4 Belief

A tie stores no belief mass, no factor is minted for it (section 1), and its type has
`moves_belief = false`. Its belief is derived on read: the highest `truth_value` among its evidence
claims, which the viewer can always read in full (6.2). A path's belief is the product of its hops',
reported with the path and never stored (12.9). `truth_value` is what the ruling names; the
instance's convention for ordering by belief is the pignistic probability, so the derivation is one
function, and moving it to that measure later changes no stored row.

## 5. The relationship types

### 5.1 In the kernel's relation registry

By ruling 12.5 the types are rows of 416's `relation_registry` and entries of the Rust `REGISTRY`,
with no second registry: a tie is an edge, so its type is an edge relation. Both gain these columns,
kept equal by the existing test (`relation_registry_416.rs`):

| Column | Meaning | Value for an existing relation |
|---|---|---|
| `label` | display text | its name |
| `symmetric` | stored once in canonical order; the inverse is itself | true for `contradicts`, `corroborates` (replacing `SYMMETRIC_CLAIM_RELATIONSHIPS`) |
| `inverse_name` | for a directed type, the name a reader may ask from the other end; never stored as an edge | NULL |
| `transitive` | whether a reader may infer through it | false |
| `category` | `epistemic`, `structural`, `social` or `sensitive` | `epistemic` or `structural` |
| `external_term` | the FOAF, W3C ORG or schema.org term, for export. `prov_term` stays PROV-O only | NULL |
| `domain_kinds`, `range_kinds` | the `subject_kind` values admitted when set | NULL (unconstrained) |
| `roles` | the allowed values of `role` | empty |
| `reserved` | generic edge writers refuse the name | true for `CORROBORATED` |
| `declared_group_required`, `evidence_required` | the database rules of 4.2 | false |

Every social row has endpoint types `agent` to `agent`, `moves_belief = false`,
`enforced_on_write = true`, and the last three flags true. `prov_term` is NULL: a tie is not a PROV
relation, and the PROV-O export does not reach it (9.3).

The registry describes a name; the behaviour behind it stays in the extension. Adding a type is a
kernel migration, as for any relation (054 already seeds an entity type, `synthesis`, whose table
EpiScience's migrations create). The admin-gated runtime registration that 3999198e mentions is not
built.

**Spelling.** The keys are lower case. `AFFILIATED_WITH`, `EMPLOYED_BY` and `MEMBER_OF` are different,
existing relations that differ from three of the keys only by case (section 1). Social keys are
compared exactly, are never added to `CASE_FOLDED_RELATIONSHIPS`, and the readers that compare
`lower(relationship)` are corrected before the rows land. An `AFFILIATED_WITH` edge stays the
affiliation a document printed for an author, part of a claim's provenance; the social reads do not
read it (12.13). A writer who wants the tie writes it, citing that claim as evidence.

### 5.2 The types

The seed of 3999198e, plus the organisation relations of c83605cc. The external terms are proposed
mappings, checked against the vocabularies before the migration lands. "Person" and "organisation"
are the kinds a set `subject_kind` must match; an agent with none is admitted (3.4).

| key | direction | inverse | source -> target | external term |
|---|---|---|---|---|
| `knows` | symmetric | | person - person | `foaf:knows` |
| `colleague_of` | symmetric | | person - person | `schema:colleague` |
| `cofounder_of` | symmetric | | person - person | |
| `mentor_of` | directed | `mentored_by` | person -> person | |
| `reports_to` | directed | `manages` | person -> person | |
| `introduced_by` | directed | `introduced` | person -> person | |
| `advisor_to` | directed | `advised_by` | person -> person or organisation | |
| `founded` | directed | `founded_by` | person or organisation -> organisation | `schema:founder` (inverse) |
| `member_of` | directed | `has_member` | person or organisation -> organisation | `org:memberOf` |
| `board_member_of` | directed | `has_board_member` | person -> organisation | |
| `employed_by` | directed | `employs` | person -> organisation | `schema:worksFor` |
| `studied_at` | directed | `alumni` | person -> organisation | `schema:alumniOf` |
| `affiliated_with` | directed | `has_affiliate` | person -> organisation | |
| `invested_in` | directed | `invested_by` | person or organisation -> organisation | |
| `subsidiary_of` | directed, transitive | `parent_of_org` | organisation -> organisation | `schema:parentOrganization` |
| `acquired_by` | directed | `acquired` | organisation -> organisation | |

`roles` for the person-to-organisation types carry the positions c83605cc names (founder, chief
executive, board member, general partner, venture partner, and so on), so a status that changes over
time is two ties with intervals, not a free-text caveat. `introduced_by` is really three-place (who
was introduced to whom, by whom); the seed records the pair only, and the third party is an
allow-listed key in `properties.tie`.

### 5.3 Sensitive categories are excluded by default

The seed holds no kinship or family relation and no relation that states a sensitive attribute
(health, religion or belief, political opinion, trade-union membership, sexual life, ethnicity,
immigration status). `category` makes the exclusion a checked rule rather than an absence: the tie
writer refuses a `sensitive` type unless the owning group has been enabled for it by an operator act,
recorded in the extension, and no migration enables a group (1c02326b (5)).

### 5.4 Writes and reads

- The tie writer refuses an unregistered type, a type whose kinds contradict an endpoint's (3.4), and
  a role outside the type's list, each with its own refusal code (a 400-class answer with a stable
  `code`, the same on REST and MCP).
- A read may name a key or its inverse. Asking `invested_by` from organisation O returns the
  `invested_in` rows whose target is O, reported with the inverse name; the stored row is the same
  one either way, so "an inverse query returns the same edge from either endpoint" (3999198e) holds
  by construction.

## 6. Visibility and privacy (1c02326b)

| Req. | Requirement | Mechanism |
|---|---|---|
| (1) | person nodes and ties private to the owning group by default; never public unless publicized | 6.1 |
| (2) | a tie's visibility is the most restrictive of its endpoints and evidence; no redacted stub | 6.2, 6.3 |
| (3) | social traversal projected per viewer | 6.3, section 9 |
| (4) | ingest-created author nodes not readable by every agent, or separate from person nodes | 6.4 |
| (5) | no sensitive attributes from ingest; registry excludes sensitive relations | 5.3, 6.5 |
| (6) | a person node and its ties erased as a unit | section 8 |

### 6.1 Private by default

- **Owner.** When a create or tie call names no group, the owner is the caller's default team; else
  that of the live human who operates the caller; else the only team the caller can write; else the
  call is refused, naming the choice to make (12.4). This is the kernel's existing team resolution
  (`ClaimRepository::resolve_visibility_choice`, its team arm). It differs from the claim default on
  purpose: a claim may follow a private default into the writer's personal group, and a node or tie
  never does.
- **Nodes.** The create verbs make a scoped node. `visibility: public` is refused with its own code
  (12.2). A public person node exists only by widening, through the kernel's author-node widening
  (34864fb5).
- **Ties.** Every tie declares its group, and the database refuses one that does not (4.2). The
  declaration is always recorded, and neither a re-meet nor a plain UPDATE widens a declared edge
  (K2). So widening a person node never publishes the ties on it, which on `main` today it would
  (section 1).
- **No public ties in the first version.** 1c02326b allows a tie to be publicized; this design does
  not build the verb. If it is added, it is a separate, audited act, admitted only when both endpoints
  and every evidence claim are public, and whether a tie to a principal may be published at all is
  then an operator question.
- **Events.** No event carries a person's or organisation's name. The create verbs insert without
  `agent.registered`, as `create_group_author_conn` does (section 1); the tie writer publishes no
  edge event; merge and erase publish ids only, to readers of the row (K8). The event log is
  append-only, so a name published there cannot be withdrawn by the application.

### 6.2 The most restrictive endpoint, including evidence

The edge row can hold two owners and knows nothing of evidence (section 1). Ruling 12.6 answers with
two rules together; neither alone is enough.

1. **On write**, the owning group G must be able to read everything the tie names: each endpoint is
   unscoped or scoped to G, and each evidence claim is public or owned by G alone. Otherwise the write
   is refused with one answer, the same whether the item does not exist or the caller cannot see it.
   So one owner is always enough, no tie is co-owned, and a tie never starts wider than its inputs.
2. **On read**, a restrictive SELECT policy on `edges` (K3) admits a row that has evidence only when
   the viewer may also read both endpoint rows and every evidence claim, each asked under its own
   table's row security. A later narrowing of an endpoint or an evidence claim therefore hides the tie
   at once, with no copied visibility to go stale and no re-meet job.

Because the rule is on `edges` itself, the kernel's readers get it too. Four things about it are
requirements on the implementation, not assumptions:

- **Cost.** `edges` is on every hot read path. The policy first tests a boolean column on the row
  (`evidence_bound`, set by the insert trigger from the registry), so an ordinary edge pays one column
  test. The plan and timing of the main edge reads are measured before and after.
- **Failing closed.** `edge_evidence` rows carry a copy of their edge's tenancy, so a viewer who passes
  the edge's own tenancy sees every link, and a link whose claim row security hides counts against the
  row. A row marked `evidence_bound` with no link visible is hidden, never shown.
- **Definers.** Row security does not bind a security-definer function or a maintenance session.
  Every definer that returns or counts edges is listed, and each either applies the same rule or is
  shown not to reach agent-to-agent edges. Aggregates and layouts precomputed by a maintenance role
  exclude the `social` and `sensitive` categories.
- **Recursion.** The policy reads `claims` and `agents`, so neither table's policies may read `edges`.
  This is checked when the policy is written.

An elevated administrator's session keeps its existing audited read arm: evidence it can read is
readable to it, so the rule adds nothing there.

### 6.3 No redacted stub

A viewer who cannot read a tie, or either of its endpoints, gets nothing: not the row, not a
placeholder, not a count. A tie or node id the viewer cannot read answers exactly as an id that never
existed (the same status, code and body), as `find_agent` and `get_agent` already do for a scoped
author node. An endpoint that IS readable but is an unnamed human is not a stub: it is the ordinary
nameless form of 3.4, identical to a nameless service principal.

No count over `agents` may include scoped rows either. 396's audience estimate counts every `agents`
row under its definer (section 1), so a group's private person nodes would move the estimate another
group sees. K7 restates it to agents every reader can read (`scope_group_id IS NULL AND
subject_kind IS NULL`), which also closes the same leak for 405's scoped author nodes.

### 6.4 Ingest-created author nodes

405 covers team and private ingests: a group's author node is readable only through that group. What
it left open (section 1) is 34864fb5's remaining work, which the build waits for (12.11). An author
node may now be a tie endpoint (3.4), but it stays a separate row of a separate kind: a tie on it
does not make it a person node, and no ingest writes a tie or a person node.

### 6.5 No sensitive attributes

- `properties` on a person or organisation node, and `properties.tie`, accept an allow-list of keys
  (aliases, `org_kind`, a homepage, the third party of an `introduced_by`, a note, and the tie fields
  of 4.1); any other key is refused. It holds no key for health, family, immigration, politics,
  religion or the other sensitive categories, so no writer can attach one as a structured attribute.
- Free text (a note, a claim's content) is the writer's: the design does not scan it. Claims about a
  person keep their own tenancy, and a tie citing them is bounded by it (6.2).

## 7. External identifiers and merge (8bd5bca8)

### 7.1 Identifiers (K5)

- `external_identifiers` (423) gains the record kind `agent`. Its key scope (`record_group_id`) is
  the node's `scope_group_id`, or the world group for an unscoped node, so one identity names at
  most one current agent per scope, and a group's private node and the public node of the same person
  can coexist until they are merged. The crosswalk's read rule (a row is readable only while its
  record is) already makes it no wider than the node.
- 423's `external_identifiers_current_key` spans every record kind (section 1), so a group's person
  node and a claim or paper of the same group could not both hold one identity (a `wikidata` id,
  say). A new migration narrows that index to the existing kinds and adds a partial unique index of
  the same shape for `record_kind = 'agent'`.
- Schemes: `orcid` and `ror` (kept in step with the existing `agents.orcid` / `ror_id` columns),
  `github`, `linkedin`, `crunchbase`, `lei`, `wikidata`, and `email-hmac`.
- **Email** (12.7). An address is never stored, as a value or as a plain hash: a plain hash can be
  reversed by guessing and links one person across instances. `email-hmac` is a keyed HMAC of the
  normalised address, computed by the extension with a per-instance secret held outside the database.
  This overrides the email hash that 4e093f21 and 8bd5bca8 ask for. Rotating the secret orphans every
  stored value, because the addresses are not kept: custody and rotation are the operator's to set
  (section 12, open question 4).
- `find_agent` takes an `external_id` filter (`scheme`, `id`) and returns the agents the viewer may
  read with that identity: at most one per scope (12.12). Collapsing them to one at read time would
  tell a member of one group what another group holds. 8bd5bca8's "exactly one node" therefore reads
  "exactly one per scope the viewer reads".
- `create_person_agent` with an identifier the scope already holds returns that node (idempotent),
  and reports near-duplicates by name as candidates instead of creating silently (4e093f21).

### 7.2 Merge (K6)

`merge_agents(canonical, duplicates[], reason)` follows 406's paper merge, which is reviewed and
revertible. It rewrites kernel rows that no application session can write, so it is a kernel function
and a kernel tool, and it works with no extension installed:

- re-point every `edges` row with a duplicate at an agent end, whatever its relationship: ties, and
  the `authored`, `asserts`, `ATTRIBUTED_TO`, `AUTHORED`, `AFFILIATED_WITH` and `WAS_ASSOCIATED_WITH`
  rows, most of them world-owned (section 1). The record lists every edge moved, with its old ends, so
  the revert can move it back. The old ends are also what the edge's signature covered: a re-pointed
  edge reports that its content no longer matches, as any re-pointed edge does;
- three cases need a rule of their own. An edge between the duplicate and the survivor would become a
  self-loop: it is retired and recorded, not moved. A symmetric relation (5.1) has its ends put back
  in canonical order. Two current rows that now state one tie are both kept, because the kernel does
  not read `properties.tie`, and the social reads report them as one hop with both rows' evidence;
- re-point 371's identity-link references, and leave a `merged_into` redirect so an old id resolves
  for a viewer who may read both rows;
- record one `agent_merges` row (what moved, what was retired, the metadata disagreements) and one
  audited event naming ids only. `revert_agent_merge(merge, reason)` undoes it.

Who may merge, and when:

- Automatically, only on a strong identifier: both rows hold the same identity in the crosswalk.
- A name-only or otherwise ambiguous match is never merged by the system, since distinct people share
  names (34864fb5 (6)). It becomes a candidate (7.3).
- Within one scope, an owning-group writer may merge. Across scopes (a group's node into the public
  node), only through 34864fb5's widening.
- A principal is never merged; it is linked (3.3). `merge_agents` refuses a principal pair and records
  a "kept distinct" decision with its reason in `agent_merges` (12.12), which 8bd5bca8's DONE accepts.
  The ingest author rows of the set are linked to the principal through 371 or merged into a person
  node.

### 7.3 Match candidates

036's `match_candidates` holds claim pairs only and has no row security (section 1). A candidate
pairing group G's private node with the public node of the same name would tell every reader that G
holds a person of that name. So candidates go in a new tier-A table, `agent_match_candidates`
(12.14), **in the extension**: the two node ids in canonical order, the reason, the decision, the
decider, and an owning group, with FORCE row security. The owner is the scoped node's group; for two
public nodes, the group 6.1 resolves. A row is readable only to a viewer who may read the row and both
nodes, and a pair whose nodes the owning group cannot both read is never filed. Accepting a candidate
calls the kernel's merge.

The table is in the extension, and 34864fb5's widening is kernel work that lands first, so the kernel
cannot file into it. When a widening meets a public node of the same name and no shared strong
identifier, the kernel leaves both nodes as they are and says so in its answer. That is already the
safe outcome. The extension's `find_agent_matches` finds such pairs later, from the nodes themselves.

## 8. Erasure as a unit (1c02326b (6))

The extension's `erase_agent(node, reason)` removes a person or organisation node and what the social
graph holds about it, in one transaction: it deletes the extension's rows, then calls the kernel's
erase function (K6) for the kernel's.

| Row | Effect |
|---|---|
| `edges` rows with the node at an end whose relation is `social` or `sensitive`, retired ones included, and their `edge_evidence` rows | deleted |
| `AFFILIATED_WITH`, `EMPLOYED_BY` and `MEMBER_OF` edges between the node and another agent | deleted (12.13). They state a tie, and are world-owned, so a public affiliation of an erased person would otherwise survive. No factor or mass exists for an agent-to-agent edge (section 1) |
| `edges` rows that are a claim's provenance: `ATTRIBUTED_TO`, `AUTHORED`, `authored`, `asserts`, `WAS_ASSOCIATED_WITH` | kept, pointing at the tombstone: they are the claim's record of who said it, and once the tombstone holds no name they name nobody. A paper's author count must come from these edges, not from a join on readable `agents` rows (every such reader is checked when the erased arm lands) |
| any other agent-to-agent edge (`OPERATED_BY`, `MANUFACTURED_BY`, the role-projection edges) | kept: identity, device and authority records, not social ties. The erased relations are a list, never "every agent-to-agent row" |
| the node's `external_identifiers` rows | deleted |
| `agent_match_candidates` rows naming the node | deleted, by the extension. 036's `match_candidates` is not touched |
| `agent_merges` rows naming the node, and its `merged_into` redirects | the personal fields cleared; the row kept as a record that a merge happened. A merge of an erased node cannot be reverted |
| the `agents` row | reduced to a tombstone: `display_name`, `properties`, `labels`, `metadata`, `state_reason`, `orcid`, `ror_id` and `subject_kind` cleared, `state = 'erased'`; the id stays. 3.2's CHECK admits an erased scoped row that holds neither key. `agents_identity` (405) gains an arm that hides an erased row from every session but the bypasses, so every read answers it as an unknown id; foreign keys still resolve |
| `agent_state_history`, `provenance_log`, security events, `agent_identity_links` | kept: append-only. The erase writes one transition to `erased`, and every writer of them for a person or organisation node carries ids only |
| `events` rows that carry the node's name | none for a node created by the create verbs (6.1). A node merged from a PUBLIC ingest author was registered through the shared insert path, so its name is in an `agent.registered` payload that the application cannot change. The erase report lists those event ids, and the operator redacts them with the maintenance role on each erasure, by a runbook (12.8) |
| claims that mention the person, and the documents those claims came from | not deleted: they are other writers' records with their own tenancy. The erase report lists the ones the caller may read, for review (12.8) |

**Who.** An instance administrator, on the request of the owning group's admin or of the person
(12.8). The report goes to the administrator; a request whose node another group owns is not
confirmed to the requester.

**A principal's row is not erased this way.** A principal may be a tie endpoint (3.4), but its
`agents` row is an account. On a principal's request the verb deletes the social edges at that agent
and the extension's rows naming it, and leaves the account, its identifiers and its provenance alone.

**Backups** are outside the database and keep what they hold until they expire. Their retention rule
is the operator's to set (section 12, open question 5).

## 9. Traversal scope (db724e4e)

### 9.1 The reads

| Read | Arguments | Returns |
|---|---|---|
| `get_social_neighborhood` | `agent_id`, `max_degree` (at most 3), `relationship_types?`, `min_belief?`, `as_of?`, `limit` | nodes by degree, each with every path found to it, and each hop's edge id, relationship (as read from that end) and evidence claim ids |
| `find_connection_path` | `a`, `b`, `max_hops` (at most 4), `relationship_types?`, `k` (at most 5) | the shortest path and up to k shortest paths, with the same per-hop detail and each path's derived belief |
| `get_mutual_connections` | `a`, `b`, `relationship_types?` | the nodes tied to both, with the two ties each |

### 9.2 Scope rules

- **Per viewer, structurally.** Every hop reads `edges` and `agents` on the caller's stamped
  connection, under row security, with no definer. So a path through a tie, node or evidence claim
  the caller cannot read is never found; it is not found and then removed. Counts and path counts
  are over readable paths only.
- **Social types only.** A hop follows an edge whose relation has the category `social` (or
  `sensitive`, where enabled). Provenance, `AFFILIATED_WITH`, `OPERATED_BY` and role edges are not
  followed (12.13), though they are agent-to-agent rows of the same table.
- **A start node the caller cannot read** answers as an unknown id, identical to a node that does
  not exist.
- **Principals and author nodes** can lie on a path (12.3), shown through the identity projection.
- **Retired ties** are excluded. `as_of` reads the record as it stood (`created_at <= as_of` and
  `valid_to` unset or later) and the tie's own interval at that date (`holds_from <= as_of <=
  holds_to`, open ends included). Visibility is always the viewer's present one, never that of the
  `as_of` date.
- **Direction**: a hop may follow a tie from either end; a directed type is reported with its name
  from the source end and its inverse from the target end.
- **Organisation hubs**: by default the reads follow person-to-person types only. Organisation hops
  (`member_of`, `employed_by`, ...) are followed only when the call names them, because one large
  organisation would otherwise put most of the graph at degree 2.
- **Transitive types** are not expanded by these reads; `subsidiary_of` chains are their own hops.
- **Bounds** (12.10): the limits above, plus a per-call frontier cap and a statement timeout set from
  measurements on the acceptance fixture. A call that hits a bound says so (`truncated`), rather than
  returning a silently partial answer.

### 9.3 The kernel's own readers

Because a tie is an edge, `traverse`, `get_neighborhood` and the edge list return it at once, for a
viewer who may read it, under the rule of 6.2. That is the benefit ruling 12.1 chose, with two limits
as measured on `main` (section 1). `traverse` follows outgoing edges only, so it finds a symmetric tie
from one end; `get_neighborhood` finds it from both. The PROV-O export does not carry ties: it follows
claim-to-claim edges only, and a tie is not provenance, so this design leaves it so.

Being an edge is also a new exposure for readers written before private agent-to-agent edges were
common, so each is audited before the first tie is written: that it reads on a stamped connection;
that it shows an agent's name only through the identity projection; that it does
not treat a social edge as support, lineage or a belief path; and that no public aggregate or layout
counts one.

## 10. API surface and build order

### 10.1 Surface

Every capability ships a REST route and an MCP tool with parity tests (same viewer rules, same refusal
codes). The extension's tools carry its gateway prefix and its routes are served by its own server
under its own path, written `<ext>` here. 4af84e07 asked for all of them under `/api/v1`; the
placement ruling changes that.

| Capability | Where | MCP tool | REST route |
|---|---|---|---|
| create a person | extension | `create_person_agent` | `POST <ext>/persons` |
| create an organisation | extension | `create_organization_agent` | `POST <ext>/organizations` |
| write a tie | extension | `link_agents` | `POST <ext>/agents/:id/ties` |
| list a node's ties, with counts by type | extension | `list_agent_ties` | `GET <ext>/agents/:id/ties` |
| end, retire or correct a tie | extension | `patch_agent_tie` | `PATCH <ext>/agents/:id/ties/:tie` |
| list and decide match candidates | extension | `find_agent_matches`, `decide_agent_match` | `GET <ext>/matches`, `POST <ext>/matches/:id/decision` |
| neighbourhood, paths, mutuals | extension | the three reads of section 9 | `GET <ext>/agents/:id/neighborhood`, `GET <ext>/agents/:a/paths/:b`, `GET <ext>/agents/:a/mutual/:b` |
| erase | extension | `erase_agent` (admin) | `POST <ext>/admin/agents/:id/erase` |
| list relation types | kernel | `list_relation_types` | `GET /api/v1/relation-types` |
| find by external id | kernel | `find_agent` (new filter) | `GET /api/v1/agents/search` (new filter) |
| merge, and revert a merge | kernel | `merge_agents`, `revert_agent_merge` | `POST /api/v1/agents/merges`, `POST /api/v1/agents/merges/:id/revert` |

`get_agent` reports `kind` and is otherwise unchanged: a tie summary would make a kernel read depend
on the feature.

### 10.2 Order

By ruling 12.11 no child of 4af84e07 starts until ALL of 34864fb5 is done: author-node widening,
merging and narrowing, the two other writers of public author rows, and the earlier public author
nodes (section 1). The build is also on hold as a whole.

The kernel changes K2 to K8, and K1's columns, are not steps of this build. Each is kernel work of its
own, scheduled (or declined) on its own reason (2.2), and neither the hold nor this order applies to
it. The build consumes them. Once 34864fb5 is done and the hold is lifted:

1. **The relationship types**: K1's social rows (3999198e), after K1's columns, K2, K3 and the reader
   audits of 6.2 and 9.3, so no tie can be stored before its guards exist.
2. **The extension's skeleton**: repository, ledger, contract assertion naming the kernel objects it
   uses, server, gateway mount.
3. **Person and organisation nodes** (4e093f21, c83605cc). Needs K4, K5, K7.
4. **Ties** (6607e20a) with the privacy rules (1c02326b). Needs K1 to K3, K8. 1c02326b's
   DONE test (two application-role sessions; a private node, its ties and their paths invisible to the
   second) lands here for reads that exist, and is extended in step 6.
5. **Match candidates, merge and erasure** (8bd5bca8, 1c02326b (6)). Needs K6.
6. **Traversal** (db724e4e).
7. **Acceptance** (37fe2d67): a synthetic fixture in the extension's CI with the shape of the
   hand-built map (first- and second-degree ties, one second-degree node reachable by three paths,
   unverified ties at lower confidence) and the four checks of 37fe2d67. Migrating the real map is an
   operator step outside both repositories; its stand-in claim-to-claim edges are retired, not deleted.

The discourse-graph children follow, per the approved order.

## 11. Test plan

Every privacy test runs as two application-role sessions on a database migrated from empty. K marks a
kernel test (it names no social type, using a test relation with the same flags); X an extension test.

| | Test | Pins |
|---|---|---|
| K | an agent-to-agent edge of a `declared_group_required` relation with no declared group is refused, by any writer, raw SQL included | 4.2, 6.1 |
| K | an edge declared to G on a node scoped to G stays `('group', G)` when that node is widened; a plain UPDATE to public is refused | 6.1, K2 |
| K | an `evidence_required` edge with no evidence row fails at commit | 4.2 |
| K | narrowing an evidence claim or an endpoint hides the edge at once from a reader who loses it, through `traverse`, `get_neighborhood`, the edge list and every listed definer | 6.2, 9.3 |
| K | the plans of the main edge reads are unchanged for an edge with no evidence | 6.2 |
| K | every generic writer, PATCH and DELETE refuses a `reserved` relation | 4.2 |
| K | the registry and `REGISTRY` agree on every new column; `symmetric` agrees with today's constant; no `social` row moves belief | 5.1 |
| K | `employed_by` and `EMPLOYED_BY` stay two relations to every writer and reader; likewise the other two pairs | 5.1 |
| K | an event about an agent-to-agent edge the viewer cannot read is not listed | K8 |
| K | 396's audience estimate seen by group H is the same before and after group G creates scoped agents | 6.3 |
| K | an agent and a claim or paper of one group may hold the same external identity; two agents of one scope may not; a lookup returns one agent per readable scope | 7.1 |
| K | a merge re-points every agent-end edge, retires a would-be self-loop, keeps symmetric rows canonical, and reverts exactly | 7.2 |
| K | a principal pair is refused by `merge_agents` and recorded as kept distinct with its reason | 7.2 |
| K | a name collision on widening leaves both nodes and reports it, with no extension installed | 7.3 |
| K | erase deletes the listed relations and identifiers, keeps attribution, `OPERATED_BY` and role edges, and leaves a tombstone that `get_agent`, `find_agent` and the agent list answer as an unknown id | 8 |
| X | a scoped person node, its ties and every path through them are invisible to a session outside the group, through every read of section 10, with the unknown-id answer | 6.1, 6.3, 9.2 |
| X | a tie naming an evidence claim or endpoint the owning group cannot read is refused, with the same answer as a non-existent id; a stored tie never has a co-owner | 4.2, 6.2 |
| X | with no group named: the default team, the operator's team, the only writable team, then a refusal; never the personal group, even with a private default set | 6.1 |
| X | a tie to a registered human the viewer may not name is byte-identical, ids aside, to one to a nameless service principal, in every read; a kind refusal is the same for both | 3.4 |
| X | a principal and an ingest author node are accepted as endpoints; no ingest path writes a tie or a person node | 3.4, 6.4 |
| X | a public person node cannot be created directly | 6.1 |
| X | an unregistered type, a contradicting kind, a role outside the list, a sensitive type and a key outside the allow-list are each refused with their own code, identically on REST and MCP | 3.4, 5.3, 5.4, 6.5 |
| X | each type's direction, symmetry and inverse; a symmetric tie written from either end is one row; an inverse read returns the stored row | 5 |
| X | two concurrent writes of one tie, dated or undated, leave one row | 4.2 |
| X | an ended tie is current, a retired one is not; correcting a tie leaves the old row retired and both signatures matching; `as_of` answers each correctly | 4.3, 9.2 |
| X | creating a node, writing a tie, merging and erasing publish no event carrying the node's name, and no tie event reaches a second session | 6.1 |
| X | a candidate pairing G's private node with a public node is invisible outside G; a pair G cannot read both ends of is never filed; a name-only match merges nothing | 7.3 |
| X | erasing a node removes its ties and candidates in one transaction; a failure in either half leaves both; erasing at a principal leaves the account | 8 |
| X | the social reads follow no provenance, `AFFILIATED_WITH`, `OPERATED_BY` or role edge | 9.2 |

## 12. The rulings

### Rulings applied

All fourteen points were ruled on 2026-12-19. "Differs" marks a choice other than the one this note
recommended before the ruling. The point numbers are those cited in the text as 12.1 to 12.14.

| Point | Question (backlog) | Ruled | | Applied in |
|---|---|---|---|---|
| 12.1 | where ties live (2c38779b) | (a) `edges` rows between agents, a group declared on every write; the feature is developed outside the kernel | differs | 2, 4, 6.2, 8, 9.3 |
| 12.2 | how a person node becomes public (af759170) | (a) never directly, only by widening | | 6.1 |
| 12.3 | who can be an endpoint (5708983e) | (b) any agent, with the identity visibility rule applied to each endpoint on every read | differs | 3.4, 9.2 |
| 12.4 | the owner when none is named (327cc082) | (a) the caller's default team, else its human's, else its only writable team, else refused | none was made | 6.1, 7.3 |
| 12.5 | the registry (d5ef8e87) | (b) extend 416's `relation_registry` and `REGISTRY` | differs | 5 |
| 12.6 | the meet with evidence (5c0fd9cd) | (a) one owner that can read every input, checked on write, plus the read-time check | | 6.2 |
| 12.7 | email identifiers (e0dae992) | (a) a per-instance keyed HMAC only | | 7.1 |
| 12.8 | erasure (5fd4b695) | (a) an instance admin, on request; claims listed for review; old event payloads redacted on each erasure | | 8 |
| 12.9 | belief (59235ebd) | (a) the strongest readable evidence; a path is the product | | 4.4 |
| 12.10 | traversal bounds (d605d03b) | (a) degree 3, hops 4, k 5, organisation hops on request, cap from the fixture | | 9 |
| 12.11 | order against 34864fb5 (ff64e57b) | (b) wait for all of it | differs | 10.2 |
| 12.12 | external-id lookup, principal duplicates (c3281954) | (a) one node per readable scope; principals kept distinct, never merged | | 7.1, 7.2 |
| 12.13 | existing agent edges (10878631) | (a) `AFFILIATED_WITH` stays provenance; merge re-points, erase deletes it | | 5.1, 7.2, 8 |
| 12.14 | match candidates (d6a9031c) | (a) a new tier-A table, in the extension | | 7.3 |

12.1 (a) and 12.6 (a) constrain each other: the edge row cannot express evidence, so applying both
needs the read rule of K3. 12.1 (a) and 12.11 (b) together also retire an earlier statement of this
note, that the first build can have no public person node: widening will exist by then. Ties still have
no public form (6.1).

Item texts this note overrides, to be amended when the items unblock: the email hash in 4e093f21 and
8bd5bca8; "exactly one node" in 8bd5bca8; `valid_from` / `valid_to` as the tie's interval in 6607e20a;
the `/api/v1` paths in 4af84e07's children.

### Still open for the operator

1. **K3 and K4 in the kernel.** Is a kernel read rule for cited evidence, and a kernel
   `subject_kind`, acceptable under the rule against kernel mechanisms for one feature? Proposed: yes;
   2.2 gives the fallback and its cost.
2. **The social names in the kernel's registry.** Ruling 12.5 puts them there, by kernel migration;
   the alternative that keeps the kernel free of them (the extension registers its own rows) needs a
   registration function the ruling did not ask for. Proposed: as ruled.
3. **The seed list and role lists** (5.2): confirm them.
4. **The email secret's** custody and rotation (7.1). Until set, `email-hmac` is not enabled.
5. **Backup retention** for erased people (section 8).
6. **Notice to a principal.** With any agent admitted as an endpoint, a group can record ties about a
   registered user who is not told (3.4). Proposed: as stated there, the same as for claims.

The sign-off is recorded as a ruling claim on 7b766668. The children of 4af84e07 are unblocked by that
ruling and by the completion of 34864fb5, not by the merge of this note.

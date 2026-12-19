# Social graph: person and organisation agents, relationship ties, and their privacy

**Status:** Proposed design (backlog 7b766668, 2026-12-19), drafted for operator sign-off. Not
implemented, and it binds no code until the operator signs it off (section 12). Section 1 ("Today")
describes the schema as it is on `main`. Every other section is a proposal, and every name in it
(table, column, function, tool, route, refusal code) is provisional.

## 0. What this note decides, and what it does not

The parent item 4af84e07 asks for native support of friend-of-a-friend (FOAF) and related social
ontologies: people and organisations as first-class nodes, typed ties between them, and traversal
over those ties, across the data model, the REST API and MCP. The operator approved the work in
this order: first tenancy for papers and author agents (34864fb5), then one design note for the
social graph (this note), then the discourse graph (the recorded-communications children, for
example d05ce451 and 73f2faec). The children of 4af84e07 stay blocked until this note is signed.

This note covers:

| Section | Topic | Backlog input |
|---|---|---|
| 2 | Agent kinds: person and organisation nodes, and how they relate to author nodes and principals | 4e093f21, c83605cc, 34864fb5 |
| 3 | The relationship-tie table: typed, evidence-cited, time-bounded | 6607e20a |
| 4 | The relationship-type registry: direction, symmetry, inverse | 3999198e |
| 5 | Visibility and privacy: the six requirements | 1c02326b |
| 6 | External identifiers and merge | 8bd5bca8 |
| 7 | Erasure as a unit | 1c02326b (6) |
| 8 | Traversal scope | db724e4e |
| 9 | API surface (REST and MCP pairs) | 4af84e07 |
| 10 | Build order and dependencies | 37fe2d67 |
| 11 | Test plan | all |
| 12 | Operator sign-off points | |

Not covered: the discourse graph (conversations, messages, channel connectors, contact capture;
backlog faace229 and its children), the triple index (33a7341c, resolved separately), and any
data migration of existing claims into ties beyond the acceptance fixture of 37fe2d67.

Examples in this note use placeholders (person A, person B, organisation O, groups G and H). A
social graph is personal data about people who are not users of the instance; nothing in this
repository, its tests or its fixtures names a real person.

## 1. Today (measured on `main`)

| Fact | Where |
|---|---|
| People exist only as `agents` rows. A third party becomes one only as a side effect of a document ingest (`ingest_author`, a name-derived `seed-derived` key, migration 230), or as an organisation agent the provenance route creates for an affiliation (`AFFILIATED_WITH`, `routes/provenance.rs`). | 001, 230 |
| `agents.agent_type` defaults to `'human'` and is not evidence of anything; `find_agent` / `get_agent` derive `kind` from evidence (`repos/agent_lookup.rs`), so no node can be typed person or organisation today. | 001, `agent_lookup.rs` |
| `agents` is tier B (069's `tenancy_exempt`). Migration 405 added `agents.scope_group_id` and `scoped_name_key`: a team or private ingest writes its name-only authors as its own group's node, readable only through that group. The CHECK `agents_scoped_row_is_an_author_node` admits a scoped row only when its `key_kind` is `seed-derived` and it is owned by a real group. The CHECK keys on the key kind, not on what kind of agent the row is: 230 also gives some principals a `seed-derived` key (the legacy workflow-ingest system agent, the unkeyed LLM identities), and the CHECK alone would admit them scoped. What keeps every principal (OAuth-derived, registered human, system agent, operated agent) unscoped and world-readable is that no principal writer sets `scope_group_id`, and 118-style column grants. | 230, 405 |
| Still open under 34864fb5 (`docs/tenancy/papers-tenancy-followup.md` section 7, "Still open"): a group author node is not widened or merged when its claims are publicized or shared; the narrowing rule for a public author node; two other writers (the workflow ingest executor and `POST /api/v1/claims/:id/provenance`) still write public author rows; author nodes from earlier non-public ingests stay public. Papers are widened, merged and narrowed by 406. | 405, 406 |
| An edge between two agents is a row in `edges` with `source_type = target_type = 'agent'`. `epigraph_edges_tenancy` (last restated in 413) answers an unscoped agent as a public endpoint, so a tie between two unscoped agents lands `('public', world)`: public, and owned by the memberless world group, so no application session can retract it. 120's writer-owner arm covers a claim, evidence or synthesis source with a claim or evidence target only, and 413's source-owned arm workflow edges only. A tie is narrower only when its writer binds `('group', H)` at insert, which 260 records as the declared tenancy. Such rows already exist: `POST /api/v1/claims/:id/provenance` writes `ATTRIBUTED_TO`, `AUTHORED`, `AFFILIATED_WITH` (author to an organisation agent it creates) and `WAS_ASSOCIATED_WITH`, each with an agent endpoint and so world-owned (its module doc says neither the claim's owner nor the writer could take one back). | 120, 260, 413, `routes/provenance.rs` |
| An edge whose endpoints sit in two different groups is co-owned (072): readable only by a viewer in both groups. Two owners is the most the edge row can express. | 072 |
| `edges.valid_from` / `valid_to` mean record validity: `valid_to` set means the edge is retired (`patch_edge`; 423 reads an edge as current while `valid_to IS NULL`). | 001, 423 |
| `relation_registry` (416) mirrors `epigraph_core::relation_registry::REGISTRY`: per edge relationship, endpoint entity types, whether it moves belief, its PROV-O term. It has no direction, symmetry or inverse column, and no social relation is registered. | 416 |
| `external_identifiers` (423) is the crosswalk for claims, edges and papers (`record_kind`). Its unique index `external_identifiers_current_key` is `(record_group_id, scheme, external_id) WHERE is_current`, across every record kind: one current record per identity per owner group, whatever kind of record holds it. Agents are not a record kind. `agents.orcid` and `agents.ror_id` are format-checked columns from 001. | 001, 423 |
| `agent_identity_links` (371) is the only record that two agents are the same person: an admin-only, audited, reversible side link from an ingest author record to a registered human, with no edge rewrite. It refuses DELETE. | 371 |
| `match_candidates` (036) and its tools (`find_cross_source_matches`, `decide_match_candidate`) hold CLAIM pairs for a human to decide: `claim_a` / `claim_b` are foreign keys to `claims`, so the table cannot hold an agent pair. It has no row security and no tenancy columns (069 lists it as PENDING: the pair alone is a near-duplicate oracle over the private corpus); `repos/match_candidate.rs` hides a pair only by joining both claims' visibility. 118 revokes DELETE from the application role ("no statement in this repository deletes a candidate"). 417 adds a candidate state (`candidate`, `committed`, `rejected`) to claims and edges. | 036, 069, 118, 417 |
| Nothing erases an agent and its edges as a unit. `provenance_log` (001, 421) and `agent_identity_links` (371) refuse DELETE; `agent_state_history` is append-only for the application role (118); security events are append-only. Besides `display_name`, `properties`, `orcid` and `ror_id`, an `agents` row carries `labels`, `metadata` and `state_reason` (001). | 001, 118, 371, 421 |
| Creating an agent through the shared insert path (`repos/agent.rs`, `registered`) publishes an `agent.registered` event whose payload carries `display_name`. The `events` table has no row security and is listed to every reader, and it is append-only for the application role (189; only the maintenance role may delete). The one writer that skips the event is `create_group_author_conn` (405), for exactly that reason. | 189, 405, `repos/agent.rs` |
| 396's `epigraph_narrow_own_claims` estimates the audience a narrowing removes from `count(*)` over `public.agents`, read under its definer, so the estimate a caller sees depends on every row in `agents`, scoped or not (listed under "Still open" in `docs/tenancy/papers-tenancy-followup.md`). | 396 |
| `traverse` and `get_neighborhood` are claim-centric. The one hand-built network map in a deployment was stored as claim-to-claim edges with the tie in free-form properties, because no agent-to-agent writer existed. | db724e4e |
| The human identity visibility design (`docs/superpowers/specs/2026-11-24-human-identity-visibility-design.md`) decides when a registered human's NAME is shown to a viewer; an unnamed human reads exactly as a nameless service principal (its section 5, the indistinguishability contract). | 309-339 |

## 2. Agent kinds

### 2.1 The kinds

| Kind | What it is | Created by | Scope |
|---|---|---|---|
| principal | a registered human, an OAuth client agent, a system agent, an operated agent | the mint and registration paths | always unscoped (no principal writer sets a scope; section 1); naming governed by the human identity visibility design |
| ingest author | a document's named author, created by an ingest | the ingest walk | the ingest's scope (405): public for a public ingest, the group's own node otherwise |
| provenance organisation | an affiliation named in a `POST /api/v1/claims/:id/provenance` call | that route, with an `AFFILIATED_WITH` edge from the author | unscoped; world-owned edges (section 1). It is NOT an organisation node: it has no `subject_kind`, so it cannot be a tie endpoint until it is merged into one (section 6.2) |
| **person** (new) | a person recorded for the social graph, usually a third party | `create_person_agent` (4e093f21) | scoped to its owning group by default (section 5.1); unscoped only by widening |
| **organisation** (new) | a company, fund, lab, university, agency | `create_organization_agent` (c83605cc) | as person |

A person or organisation node is a row in `agents`, not a new table: the authored-by, provenance and
identity-link machinery all key on `agents.id`, and the ingest author node of the same person must
be mergeable into it (section 6) without a cross-table re-point.

### 2.2 How a person node is marked

Proposed: a new column `agents.subject_kind` (`'person'` or `'organization'`, NULL for every
other agent), written only by the two create verbs and by merge, never by `POST /api/v1/agents`.
`agent_lookup.rs` derives `kind: person` / `kind: organization` from it. It is evidence in the sense
`agent_lookup.rs` requires, because no other writer can set it (column grants, as 118 does for the
tenancy columns). `agent_type` stays as it is and is not read.

An organisation node also carries `org_kind` (company, fund, lab, university, agency, other) in
`properties` under the allow-list of section 5.5.

### 2.3 Scope: reuse 405's mechanism

A scoped person node is the same shape as a scoped author node: `scope_group_id` names the owning
group, `public_key` is the public half of a fresh keypair whose secret is discarded (`seed-derived`,
not a verifier), and nobody can compute it from the name. 405's
`agents_scoped_row_is_an_author_node` already admits such a row: it asks only for a `seed-derived`
key and a real owning group. It refuses a principal with a `derived` or `ed25519` key, but not one
of 230's `seed-derived` principals; those stay unscoped because no principal writer sets a scope
(section 1). One change to 405 is needed:

- A person node has no `scoped_name_key`: two people of one name in one group are two nodes, and
  a person node is found again by an external identifier (section 6) or by its id, never by name.
  405's `agents_scoped_name_key_shape` (scope and name key set together) is replaced by: a scoped
  row holds exactly one of `scoped_name_key` (an author node) or `subject_kind` (a person or
  organisation node). So the two kinds stay disjoint in the schema, which section 2.4 relies on.
  It also tightens 405: a scoped row with neither (for example a `seed-derived` principal given a
  scope) is refused by the schema, not only by the absence of a writer.

Row security, `epigraph_node_tenancy`'s `agent` arm and the edge meet then work unchanged for a
scoped person node, as they do for a scoped author node.

### 2.4 Relation to author nodes and principals

- A person node and an ingest author node for the same human are different rows until someone
  merges them (section 6). The ingest path never creates or edits a person node, and
  `create_person_agent` never writes `authored` or `asserts` edges (4e093f21). This is the
  "demonstrably separate" arm of 1c02326b (4).
- A person node may be LINKED to a principal (the human who is that person, once they sign in) by
  371's audited link, extended to accept a person node as the linked record. Linking never merges
  a principal and never rewrites edges (371's rule).
- Ties (section 3) have person or organisation nodes at both ends, never a principal and never an
  ingest author node. A principal or author takes part in the social graph through a linked or
  merged person node. Reason: a principal's name is disclosed by the human identity visibility
  rule, and a tie must not become a second, unreviewed disclosure path for it (sign-off 12.3).

## 3. The relationship-tie table

### 3.1 Why a table of its own, not `edges` rows

| | (a) `edges` rows, `agent` to `agent` | (b) a dedicated `agent_ties` table |
|---|---|---|
| Default visibility | public world-owned unless every writer declares a group (section 1); a writer that forgets publishes a tie | the table's own tier-A columns, with 074's no-default rule: a write that names no scope is refused |
| Meet of endpoints and evidence | at most two owners (072); evidence is not an input to the meet | one owning group, and the read rule checks endpoints and evidence on every read (section 5.2) |
| Tie interval | `valid_from` / `valid_to` already mean retirement | its own columns |
| Writers | every existing edge writer can write an `agent`-`agent` row | one writer, the tie verb |
| Belief | edges mint factors and BBAs by relationship | none stored; derived from the evidence on read (section 3.4) |
| Existing readers | `traverse`, `get_neighborhood`, the PROV-O export see ties at once | they do not; the social reads are new (section 8) |
| Erasure | edges are shared with claims, signatures and factors | the table is erased with its node (section 7) |

This note proposes **(b)**: the two requirements that are hardest to meet with edges (private by
default, and visibility bounded by the evidence too) are a table's ordinary row security. The cost
is that the claim-centric readers do not see ties; section 8 adds social reads instead
(sign-off 12.1).

### 3.2 Columns

```
agent_ties
  id                uuid PK
  source_agent_id   uuid NOT NULL -> agents(id)      -- person or organisation node
  target_agent_id   uuid NOT NULL -> agents(id)      -- person or organisation node
  relationship      text NOT NULL -> relationship_types(key)
  holds_from        date NULL                        -- the tie's real-world interval
  holds_to          date NULL                        -- NULL = open or unknown
  interval_precision text NOT NULL DEFAULT 'day'     -- day | month | year
  role              text NULL                        -- from the type's role list (section 4)
  confidence        real NULL                        -- the writer's stated confidence, 0..1
  properties        jsonb NOT NULL DEFAULT '{}'      -- allow-listed keys only (section 5.5)
  visibility        varchar(16) NOT NULL             -- 'group' | 'public'
  owner_group_id    uuid NOT NULL -> groups(id)
  writer_agent_id   uuid NOT NULL                    -- the author (credit), never the owner
  writer_group_id   uuid NOT NULL
  created_at        timestamptz NOT NULL DEFAULT now()
  retired_at        timestamptz NULL                 -- record retirement, separate from holds_to
  retired_by        uuid NULL
  retire_reason     text NULL
  candidate_state   epigraph_candidate_state NOT NULL DEFAULT 'committed'   -- 417's enum

agent_tie_evidence
  tie_id    uuid NOT NULL -> agent_ties(id) ON DELETE CASCADE
  claim_id  uuid NOT NULL -> claims(id)
  PRIMARY KEY (tie_id, claim_id)
```

Rules, enforced in the database:

- At least one evidence claim per tie (a deferred constraint trigger), so every tie carries
  provenance (6607e20a (1)).
- `holds_to >= holds_from` when both are set. A tie that ended (a board seat that ended in a given
  year) has `holds_to` set and stays current; a tie recorded in error is retired (`retired_at`).
  The two are never conflated (section 1, `edges.valid_to`).
- Idempotent on (owner group, source, target, relationship, `holds_from`) among current rows: a
  partial unique index declared `NULLS NOT DISTINCT` (as 034, 161 and 221 already do), because
  `holds_from` is nullable and a plain unique index would let two writes of one undated tie make two
  rows. A repeated write adds its evidence to the existing tie rather than adding a row.
- A symmetric type is stored once, in canonical order (the smaller uuid as source), so either
  endpoint's write lands on the same row. A directed type is stored in its registered direction;
  the inverse key never gets a row of its own (section 4).
- Both endpoints are `subject_kind` nodes whose kinds the type admits (section 4).
- `writer_agent_id` and `writer_group_id` record who wrote the tie and are never read to decide its
  owner (the instance's rule that ownership goes to the owning team, not the author's personal
  group; sign-off 12.4).

### 3.3 Retiring and correcting

`PATCH /api/v1/agents/:id/ties/:tie` and an MCP twin set `holds_to` (the tie ended) or retire the
row with a reason (it was wrong), and add or remove evidence. A retired tie keeps its row, so
`as_of` reads can answer what was believed at a time (section 8). An owner-group writer may patch or
retire; nobody else can (tier-A update policy).

### 3.4 Belief

A tie stores no belief mass. Its belief is derived on read from the evidence the viewer may read:
proposed, the highest `truth_value` among its readable evidence claims (the claims are alternative
support for one tie), and a path's belief is the product of its hops' beliefs, reported with the
path, never stored and never hard-coded (db724e4e). Because the tie is visible only when every
evidence claim is readable (section 5.2), the derivation never reads hidden evidence
(sign-off 12.9).

## 4. The relationship-type registry

### 4.1 Shape

A Rust-first registry, `epigraph_core::social_registry`, mirrored in a SQL table
`relationship_types`, with a test that fails when the two differ: the same pattern as 416's
`relation_registry` and its `relation_registry_416.rs` test. It is a separate registry from 416's,
because ties are not `edges` rows (section 3.1) and the two vocabularies must not be confused by a
reader of either (sign-off 12.5).

| Column | Meaning |
|---|---|
| `key` | canonical spelling, primary key |
| `label` | display text |
| `symmetric` | stored once in canonical order; the inverse is itself |
| `inverse_key` | for a directed type, the key a reader may ask from the other end (`invested_in` / `invested_by`); never stored as a row |
| `source_kinds`, `target_kinds` | subsets of {person, organization} |
| `transitive` | whether a reader may infer through it; false for every seeded type except `subsidiary_of` |
| `roles` | the allowed values of `agent_ties.role` for this type, or empty |
| `external_term` | the FOAF, W3C ORG or schema.org term where one exists, for export |
| `category` | `social` or `sensitive`; see 4.3 |

### 4.2 Seed set

The seed of 3999198e, plus the organisation relations of c83605cc. The external terms are proposed
mappings, checked against the vocabularies before the migration lands.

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
was introduced to whom, by whom); the seed records the pair only, and the third party is a property
under the allow-list (sign-off 12.5).

### 4.3 Sensitive categories are excluded by default

The seed holds no kinship or family relation and no relation that states a sensitive attribute
(health, religion or belief, political opinion, trade-union membership, sexual life, ethnicity,
immigration status). The registry's `category` column exists so that the exclusion is a checked
rule rather than an absence: the tie writer refuses a type whose category is `sensitive` unless the
owning group has been enabled for it by an operator act, and no group is enabled by any migration
(1c02326b (5)). Adding a type at all is a migration, as for 416; the admin-gated runtime
registration that 3999198e mentions is left for later (sign-off 12.5).

### 4.4 Writes and reads

- The tie writer refuses an unregistered type, a type whose endpoint kinds do not admit the two
  nodes, and a role outside the type's list, each with its own designed refusal code (a 400-class
  answer with a stable `code`, the same on REST and MCP).
- A read may name a key or its inverse. Asking `invested_by` from organisation O returns the
  `invested_in` rows whose target is O, reported with the inverse key; the stored row is the same
  one either way, so "an inverse query returns the same edge from either endpoint" (3999198e) holds
  by construction.

## 5. Visibility and privacy (1c02326b)

Each requirement of 1c02326b, the mechanism that meets it, and the test that pins it.

| Req. | Requirement | Mechanism |
|---|---|---|
| (1) | person nodes and ties private to the owning group by default; never public unless publicized | 5.1 |
| (2) | a tie's visibility is the most restrictive of its endpoints and evidence; no redacted stub | 5.2, 5.3 |
| (3) | social traversal projected per viewer | 5.3, section 8 |
| (4) | ingest-created author nodes not readable by every agent, or separate from person nodes | 5.4 |
| (5) | no sensitive attributes from ingest; registry excludes sensitive relations | 4.3, 5.5 |
| (6) | a person node and its ties erased as a unit | section 7 |

### 5.1 Private by default

- `create_person_agent` and `create_organization_agent` create a scoped node: `scope_group_id` is
  the owning group (sign-off 12.4 decides which group that is when the call names none). An
  explicit `visibility: public` on create is refused: a public person node exists only by widening
  through the publicize path, as an author node does under 34864fb5 (sign-off 12.2).
- `agent_ties` is tier A: `visibility` and `owner_group_id` are NOT NULL with no default, and the
  write door resolves them from the call or the group default, never to public. Publicizing a tie
  is a separate act, admitted only when both endpoints and every evidence claim are public.
- The tables get FORCE row security and a `tenancy` declaration, so 069's coverage tests and the
  tenancy ratchets cover them from the first migration.
- No event carries a person's or organisation's name. `create_person_agent` and
  `create_organization_agent` insert without the `agent.registered` event, as
  `create_group_author_conn` does (section 1), never through the shared insert tail; the tie, merge
  and erase writers publish events with ids only. The event log is listed to every reader and is
  append-only, so a name published there cannot be withdrawn by the application.
- Under the recommendations of sign-off 12.2 (a) and 12.11 (a), the first build has no public
  person node and therefore no public tie: a node becomes public only by widening, widening of
  author nodes is not on `main`, and principals and author nodes cannot be tie endpoints (2.4).
  This is the privacy-safe consequence of those two choices, not an oversight.

### 5.2 The most restrictive endpoint, including evidence

Two rules together; neither alone is enough.

1. **On write**, the owning group G of a tie must be able to read everything the tie names: each
   endpoint is unscoped (public) or scoped to G, and each evidence claim is public or owned by G.
   Otherwise the write is refused with one answer, the same whether the missing item does not exist
   or the caller cannot see it. So a tie never starts wider than its inputs, and one owning group is
   always enough: no co-owner is needed, and the three-input meet of 1c02326b (2) (two endpoints
   and the evidence) never needs a third owner (sign-off 12.6).
2. **On read**, the tie's read policy admits a row only when the viewer may read the tie
   (`visibility = 'public'` or `owner_group_id` in the session's groups) AND may read both endpoint
   rows AND every evidence claim, each asked under its own table's row security, as 423's crosswalk
   asks its record's table. So a later narrowing of an endpoint or an evidence claim hides the tie
   at once, with no copied visibility to go stale and no re-meet job.

### 5.3 No redacted stub

A viewer who cannot read a tie, or either of its endpoints, gets nothing: not the row, not a
placeholder, not a count. `get_agent`'s relationship summary counts only readable ties. A tie or a
node id the viewer cannot read answers exactly as an id that never existed (the same status, code
and body), as `find_agent` and `get_agent` already do for a scoped author node. This is the
indistinguishability rule the human identity visibility design states for unnamed humans (its
section 5), applied to social rows.

No count over `agents` may include scoped rows either. 396's audience estimate counts every
`agents` row under its definer (section 1), so a group's private person nodes would move the
estimate another group sees: a count oracle. The person-node migration restates that count to
principals only (`scope_group_id IS NULL AND subject_kind IS NULL`), which also closes the same leak
for 405's scoped author nodes.

### 5.4 Ingest-created author nodes

Covered by 405 for team and private ingests: a group's author node is readable only through that
group. Person nodes are separate rows of a separate kind (section 2.4), so the social graph never
reads an author node as a person. What 405 left open (section 1: the two other writers of public
author rows, and author nodes from earlier non-public ingests that stay public) is 34864fb5's
remaining work and a precondition of section 6's cross-scope merge, not of the tie table
(section 10).

### 5.5 No sensitive attributes

- `properties` on a person or organisation node and on a tie accept an allow-list of keys
  (aliases, `org_kind`, a homepage, the third party of an `introduced_by`, a note); any other key is
  refused. The allow-list holds no key for health, family, immigration, politics, religion or the
  other sensitive categories, so no writer can attach one as a structured attribute.
- The ingest walk never writes to a person node at all (section 2.4); its author nodes keep the
  fields they have today (name, ORCID, affiliation).
- Free text (a note, a claim's content) is the writer's: the design does not scan it. Claims about a
  person keep their own tenancy, and a tie citing them is bounded by it (5.2).

## 6. External identifiers and merge (8bd5bca8)

### 6.1 Identifiers

- `external_identifiers` (423) gains the record kind `agent`. Its key scope (`record_group_id`) is
  the node's `scope_group_id`, or the world group for an unscoped node, so one identity names at
  most one current person node per group scope, and a group's private node and the public node of
  the same person can coexist until they are merged. The crosswalk's read rule (a row is readable
  only while its record is) already makes it no wider than the node.
- 423's `external_identifiers_current_key` spans every record kind (section 1). With `agent` added
  as a kind, a group's person node and a claim or paper of the same group could not both hold one
  identity (a `wikidata` id, say): the second write would be refused. Proposed: the agent migration
  (a new migration; 423 is not edited) narrows that index to the existing kinds and adds a partial
  unique index of the same shape `WHERE is_current AND record_kind = 'agent'`, so one identity still
  names at most one current person node per group scope and no claim, edge or paper is affected.
- Schemes: `orcid` and `ror` (kept in step with the existing `agents.orcid` / `ror_id` columns),
  `github`, `linkedin`, `crunchbase`, `lei`, `wikidata`, and `email-hmac`.
- An email address is never stored, as a value or as a plain hash: a plain hash of an address can be
  reversed by guessing and links one person across instances. `email-hmac` is a keyed HMAC with a
  per-instance secret held outside the database (sign-off 12.7). This departs from 4e093f21 and
  8bd5bca8, which ask for an email hash: signing 12.7 (a) overrides that part of both items.
- `find_agent` takes an `external_id` filter (`scheme`, `id`). It returns the nodes the viewer may
  read with that identity: at most one per group scope, so one node per scope the viewer reads (the
  public node, plus one for each of the viewer's groups that holds its own node). This departs from
  8bd5bca8's "exactly one node": exactly one holds for a viewer who reads one scope, or once the
  scoped nodes have been merged into the public one, and not otherwise, because collapsing nodes
  across groups at read time would tell a member of one group what another group holds
  (sign-off 12.12).
- `create_person_agent` with an identifier the scope already holds returns that node (idempotent),
  and reports near-duplicates by name as candidates instead of creating silently (4e093f21).

### 6.2 Merge

`merge_agents(canonical, duplicates[], reason)` follows 406's paper merge, which is already
reviewed and revertible:

- re-point every tie, tie-evidence row and identity-link reference from each duplicate to the
  survivor; a re-pointed tie that now duplicates one the survivor holds is retired, its evidence
  moved onto the survivor's tie;
- re-point every `edges` row with the duplicate at an agent end, whatever its relationship: the
  `authored` / `asserts` edges and also the provenance route's `ATTRIBUTED_TO`, `AUTHORED`,
  `AFFILIATED_WITH` and `WAS_ASSOCIATED_WITH` (section 1). Those rows are world-owned under 120, so
  no application session can rewrite them; the merge is a reviewed definer function, as 406's paper
  merge is, and its record lists every edge it moved so the revert can move it back;
- leave a `merged_into` redirect so an old id resolves, for a viewer who may read both rows;
- record one `agent_merges` row (what moved, what was retired, the metadata disagreements) and one
  audited event naming ids only;
- `epigraph_revert_agent_merge(merge, reason)` undoes it.

An `AFFILIATED_WITH` edge and an `affiliated_with` tie are kept apart on purpose, although
3999198e names them as one relation. The edge is the affiliation a document printed for an author,
part of a claim's provenance, written by the provenance route; the tie is a curated, evidence-cited
statement about a person node. The social reads (section 8) read ties only. A merge carries the
edges along and does not convert them; a writer who wants the tie writes it, citing the claim the
edge belongs to as evidence. Erasure treats the edge as a tie of the erased person (section 7)
(sign-off 12.13).

Who may merge, and when:

- Automatically, only on a strong identifier: both rows hold the same identity in the crosswalk.
- A name-only or otherwise ambiguous match is filed as an agent match candidate for a human to
  decide, never merged by the system, since distinct people share names (34864fb5 (6)). It is NOT
  filed in 036's `match_candidates`, which holds claim pairs only, has no row security, and hides a
  pair only through its two claims' visibility (section 1): a candidate pairing group G's private
  person node with the public node of the same name would be listed to every reader and would tell
  them G holds a person of that name. Proposed: a tier-A `agent_match_candidates` table (the two
  node ids in canonical order, the reason, 417's `epigraph_candidate_state` for the decision, the
  decider), owned by the scoped node's group (for two public nodes, by the group sign-off 12.4
  names, never the filer's personal group), whose read rule admits a row only when the viewer may
  read the row AND both nodes, as for ties (5.2); a pair whose two nodes the owning group cannot
  both read is never filed. Its tools are `find_agent_matches` and `decide_agent_match`, and erasure
  deletes its rows (section 7) (sign-off 12.14).
- Within one scope, an owning-group writer may merge. Across scopes (a group's node into the public
  node) only through widening, which is 34864fb5's open author-node work (section 10).
- A principal is never merged; it is linked (2.4). 371 links only an ingest author record to a
  registered human, so nothing on `main` covers two principal rows that are one human (for example
  the nine duplicate nodes of one person in 8bd5bca8, several of them principal rows whose display
  name is an email address). Proposed: `merge_agents` refuses a principal pair and instead records a
  "kept distinct" decision with the reason in `agent_merges`, which 8bd5bca8's DONE accepts (the
  nodes "can be merged (or explicitly kept distinct) through merge_agents with a recorded reason");
  the ingest author rows of the set are linked to the principal through 371 or merged into a person
  node (sign-off 12.12).

## 7. Erasure as a unit (1c02326b (6))

`epigraph_erase_agent(node, reason)` removes a person or organisation node and what the social
graph holds about it, in one transaction:

| Row | Effect |
|---|---|
| every `agent_ties` row with the node at either end, and its evidence links | deleted |
| the node's `external_identifiers` rows | deleted |
| `agent_match_candidates` rows naming the node (section 6.2) | deleted. 036's `match_candidates` is not touched: it holds claim pairs only, and 118 forbids deleting from it |
| `edges` rows with the node at an agent end that state a tie: `AFFILIATED_WITH`, and any other agent-to-agent row | deleted, with their factors and BBAs (118 grants DELETE on those). They are world-owned under 120, so only the erase definer can remove them; left in place, a public affiliation of an erased person would survive the erasure |
| `edges` rows that are a claim's provenance: `ATTRIBUTED_TO`, `AUTHORED`, `authored` / `asserts`, `WAS_ASSOCIATED_WITH` | kept, pointing at the tombstone: they are the claim's record of who said it, and once the tombstone holds no name they name nobody. A paper's author count must come from these edges, not from a join on readable `agents` rows (every such reader is checked when the erased arm lands), so a paper keeps its author count when the tombstone stops being readable |
| `agent_merges` rows naming the node, and its `merged_into` redirects | the personal fields cleared; the row kept as a record that a merge happened |
| the `agents` row | reduced to a tombstone: `display_name`, `properties`, `labels`, `metadata`, `state_reason`, `orcid`, `ror_id` and `subject_kind` cleared, `state = 'erased'`; the id stays. `agents_identity` (405) gains an arm that hides an erased row from every session but the bypasses, so every read answers it as an unknown id; foreign keys still resolve, because they do not pass through row security |
| `agent_state_history` rows of the node | kept (append-only, 118). The erase writes one transition to `erased` whose `reason` carries ids only, and every writer of a person or organisation node's state writes ids-only reasons, so no row there holds a name |
| `provenance_log`, security events, `agent_identity_links` | kept: they refuse DELETE, and every new writer of them for a person or organisation node carries ids only |
| `events` rows that carry the node's name | none for a node created by the create verbs (5.1). A node that was a PUBLIC ingest author before it was merged into the person node was registered through the shared insert path, so its name is already in an `agent.registered` payload, listed to every reader. `events` is append-only for the application role (189), so the erase cannot remove it; the erase report lists those event ids, and redacting them is a maintenance-role step (sign-off 12.8) |
| claims that mention the person, and the documents those claims came from | not deleted: they are other writers' records with their own tenancy. The erase report lists the ones the caller may read, for the requester to review |

Who may erase, on whose request, and how the maintenance-role redaction of old `events` payloads is
run, are sign-off points (12.8). Backups and replicas are outside the database and need an operator
retention rule of their own.

## 8. Traversal scope (db724e4e)

### 8.1 The reads

| Read | Arguments | Returns |
|---|---|---|
| `get_social_neighborhood` | `agent_id`, `max_degree` (at most 3), `relationship_types?`, `min_belief?`, `as_of?`, `limit` | nodes by degree, each with EVERY path found to it, and each hop's tie id, relationship (as read from that end) and evidence claim ids |
| `find_connection_path` | `a`, `b`, `max_hops` (at most 4), `relationship_types?`, `k` (at most 5) | the shortest path and up to k shortest paths, with the same per-hop detail and each path's derived belief |
| `get_mutual_connections` | `a`, `b`, `relationship_types?` | the nodes tied to both, with the two ties each |

### 8.2 Scope rules

- **Per viewer, structurally.** Every hop reads `agent_ties` and `agents` on the caller's stamped
  connection, under row security, with no definer. So a path through a tie, node or evidence claim
  the caller cannot read is never found; it is not found and then removed. Counts and path counts
  are over readable paths only.
- **A start node the caller cannot read** answers as an unknown id, identical to a node that does
  not exist.
- **Retired ties** are excluded. `as_of` reads the record as it stood (`created_at <= as_of` and
  not retired by then) and the tie interval at that date (`holds_from <= as_of <= holds_to`, open
  ends included).
- **Direction**: a hop may follow a tie from either end; a directed type is reported with its key
  from the source end and its inverse key from the target end.
- **Organisation hubs**: by default the reads follow person-to-person types only. Organisation hops
  (`member_of`, `employed_by`, ...) are followed only when the call names them, because one large
  organisation would otherwise put most of the graph at degree 2.
- **Transitive types** are not expanded by these reads; `subsidiary_of` chains are their own hops.
- **Bounds**: a per-call frontier cap and a statement timeout, measured on the acceptance fixture
  before the bounds are fixed; a call that hits a bound says so in its answer (`truncated`),
  rather than returning a silently partial answer.
- The claim-centric `traverse` and `get_neighborhood` are unchanged and do not read ties.

## 9. API surface

Every child of 4af84e07 ships a REST route under `/api/v1` and an MCP tool, with parity tests (same
viewer rules, same refusal codes). Proposed pairs:

| Capability | MCP tool | REST route |
|---|---|---|
| create a person | `create_person_agent` | `POST /api/v1/agents/persons` |
| create an organisation | `create_organization_agent` | `POST /api/v1/agents/organizations` |
| write a tie | `link_agents` | `POST /api/v1/agents/:id/ties` |
| list a node's ties | `list_agent_ties` | `GET /api/v1/agents/:id/ties` |
| end, retire or correct a tie | `patch_agent_tie` | `PATCH /api/v1/agents/:id/ties/:tie` |
| list relationship types | `list_relationship_types` | `GET /api/v1/relationship-types` |
| find by external id | `find_agent` (new filter) | `GET /api/v1/agents/search` (new filter) |
| merge, and revert a merge | `merge_agents`, `revert_agent_merge` | `POST /api/v1/agents/merges`, `POST /api/v1/agents/merges/:id/revert` |
| list and decide agent match candidates | `find_agent_matches`, `decide_agent_match` | `GET /api/v1/agents/matches`, `POST /api/v1/agents/matches/:id/decision` |
| erase | `erase_agent` (admin) | `POST /api/v1/admin/agents/:id/erase` |
| neighbourhood, paths, mutuals | the three reads of section 8 | `GET /api/v1/agents/:id/social-neighborhood`, `GET /api/v1/agents/:a/paths/:b`, `GET /api/v1/agents/:a/mutual/:b` |

`get_agent` gains an incoming and outgoing tie summary (counts by type, readable ties only).

## 10. Build order and dependencies

1. **Registry** (3999198e): the Rust registry, its SQL mirror, the seed, the parity test. No
   dependency.
2. **Person and organisation nodes** (4e093f21, c83605cc): `subject_kind`, the 405 CHECK change,
   the two create verbs (with no `agent.registered` event), the property allow-list, and 396's
   audience count restated to principals only. Depends on 405 (on `main`).
3. **Ties** (6607e20a) with the privacy rules of section 5 (1c02326b): `agent_ties`,
   `agent_tie_evidence`, the write and read rules, the tie verbs. Depends on 1 and 2. 1c02326b's
   DONE test (two application-role sessions; a private node, its ties and their paths invisible to
   the second) lands here.
4. **External ids and merge** (8bd5bca8): the `agent` record kind in 423's crosswalk, the index
   split of section 6.1, the `find_agent` filter, `agent_match_candidates`, merge (ties and every
   agent-endpoint `edges` row) and revert. Same-scope merge depends on 2 and 3. Cross-scope merge
   depends on 34864fb5's remaining author-node widening (section 1), which is not on `main` yet.
5. **Traversal** (db724e4e): the three reads. Depends on 3.
6. **Erasure** (1c02326b (6)): depends on 3 and 4.
7. **Acceptance** (37fe2d67): a synthetic fixture in CI with the shape of the hand-built map
   (first- and second-degree ties, one second-degree node reachable by three paths, unverified
   ties at lower confidence) and the four checks of 37fe2d67. Migrating the real map is an
   operator step outside the repository, after 1 to 6 merge; its stand-in claim-to-claim edges are
   retired, not deleted.

The discourse-graph children follow, per the approved order.

## 11. Test plan

Every privacy test runs as two application-role sessions on a database migrated from empty.

| Test | Pins |
|---|---|
| a scoped person node, its ties and every path through them are invisible to a session outside the group, through every read and route of section 9, with the unknown-id answer | 5.1, 5.3, 8.2 |
| a tie write naming an evidence claim or endpoint the owning group cannot read is refused, with the same answer as a non-existent id | 5.2 (1) |
| narrowing an evidence claim or an endpoint hides the tie from a reader who loses it, with no other write | 5.2 (2) |
| a public person node cannot be created directly; a tie cannot be publicized while an input is not public | 5.1 |
| an unregistered type, a wrong endpoint kind, a role outside the list, and a sensitive-category type are each refused with their own code, identically on REST and MCP | 4.3, 4.4 |
| each seeded type's direction, symmetry and inverse; a symmetric tie written from either end lands on one row; an inverse read returns the stored row | 4 |
| a property key outside the allow-list is refused on nodes and ties | 5.5 |
| an ended tie (`holds_to` set) is current; a retired tie is not; `as_of` answers both correctly | 3.2, 8.2 |
| a strong-identifier match merges and reverts cleanly; a name-only match files a candidate and merges nothing; ties survive a merge | 6 |
| erasure removes the node's ties, identifiers and agent match candidates, leaves a tombstone no read can tell from an unknown id, and leaves the append-only ledgers intact | 7 |
| a principal and an ingest author node cannot be a tie endpoint, and no ingest path writes a person node | 2.4 |
| creating a person or organisation node, writing a tie, merging and erasing publish no `events` row whose payload carries the node's name, read as a second session | 5.1, 7 |
| 396's audience estimate seen by group H is the same before and after group G creates private person nodes | 5.3 |
| two undated writes of one tie land on one row | 3.2 |
| a name-only agent candidate pairing G's private node with a public node is invisible to a session outside G, through `find_agent_matches` and 036's tools alike; a pair G cannot read both ends of is never filed | 6.2 |
| a person node and a claim or paper of the same group may hold the same external identity; two person nodes of one scope may not | 6.1 |
| a merge re-points the duplicate's `ATTRIBUTED_TO`, `AUTHORED`, `AFFILIATED_WITH` and `WAS_ASSOCIATED_WITH` edges, and the revert restores them | 6.2 |
| erasing a node deletes its `AFFILIATED_WITH` edges and keeps its attribution edges on the tombstone; the tombstone's `labels`, `metadata` and `state_reason` are empty, and `get_agent`, `find_agent` and the agent list answer it as an unknown id | 7 |
| a principal pair is refused by `merge_agents` and recorded as kept distinct with its reason | 6.2 |

## 12. Operator sign-off points

Each point states the question, the options and this note's recommendation. Signing the note
signs every recommendation not marked otherwise in the operator's ruling.

1. **Where ties live.** (a) `edges` rows between agents, with a declared group on every write;
   (b) a dedicated `agent_ties` table with its own tier-A tenancy (section 3.1). Recommended: (b).
2. **How a person node becomes public.** (a) never directly: only by widening through the publicize
   path, as an author node; (b) `create_person_agent` accepts `visibility: public`.
   Recommended: (a). With 12.11 (a), this means the first build has no public person node and no
   public tie (5.1).
3. **Who can be a tie endpoint.** (a) person and organisation nodes only, with principals and
   author nodes taking part through a linked or merged person node; (b) any agent. Recommended:
   (a), so the human identity visibility rule stays the only path that names a registered human.
4. **Which group owns a node or tie when the call names none.** 1c02326b and 4e093f21 say the
   writer's group; the instance's ownership rule says the owning team, never the author's personal
   group. Options: (a) the caller's default team, refusing when it has none; (b) the caller's
   personal group (private to the caller), which the instance's ownership rule ("never default it
   to the writer's personal group") forbids, so choosing it would be an exception to that rule;
   (c) the caller must always name the group. No recommendation: this is the operator's policy
   question. It also names the owner of an agent match candidate between two public nodes (6.2).
5. **The registry.** (a) a separate `relationship_types` registry (Rust-first, SQL mirror),
   migration-only additions, the seed of section 4.2 with no sensitive-category type and with
   `introduced_by` as a pair; (b) extend 416's `relation_registry`; (c) as (a), plus admin-gated
   runtime registration now. Recommended: (a). The operator should also confirm the seed list and
   the role lists.
6. **The meet with evidence.** (a) one owning group that must be able to read every input, checked
   on write, plus the read-time check of endpoints and evidence (section 5.2); (b) co-ownership as
   on edges, with evidence outside the meet. Recommended: (a).
7. **Email identifiers.** (a) a per-instance keyed HMAC only, never the address or a plain hash;
   (b) no email identifier at all. Recommended: (a). Either option overrides the email hash that
   4e093f21 and 8bd5bca8 ask for.
8. **Erasure.** Who may erase, on whose request, and whether claims about the person are left for
   review (section 7) or erased too. Recommended: an instance admin, on the request of the owning
   group's admin or of the person, with claims listed for review rather than erased. The operator
   should also set the backup retention rule, and decide whether the `agent.registered` payloads
   of a merged former public author node are redacted by a maintenance-role step on each erasure
   (recommended) or left as a recorded limit.
9. **Belief of a tie and of a path.** (a) a tie's belief is its strongest readable evidence claim's
   `truth_value`, and a path's is the product of its hops'; (b) a Dempster-Shafer combination of
   the evidence per tie. Recommended: (a) for the first version, reported as derived.
10. **Traversal bounds.** `max_degree` at most 3, `max_hops` at most 4, `k` at most 5, organisation
    hops only on request, and a frontier cap fixed after measurement on the acceptance fixture.
    Recommended as stated.
11. **Order against 34864fb5's remainder.** (a) build steps 1 to 3 and 5 now, and cross-scope merge
    (step 4's second half) only after 34864fb5's author-node widening lands; (b) wait for all of
    34864fb5 first. Recommended: (a).
12. **External-id lookups and principal duplicates (8bd5bca8).** (a) `find_agent` by external id
    returns one node per scope the viewer reads, and a principal pair is recorded as kept distinct,
    never merged (6.1, 6.2); (b) collapse to exactly one node at read time, and merge principals.
    Recommended: (a). Signing (a) accepts that 8bd5bca8's "exactly one node" holds only per scope
    until scoped nodes are merged into the public one.
13. **Existing agent-endpoint edges.** (a) the provenance route's `AFFILIATED_WITH` edge stays a
    provenance edge, distinct from the `affiliated_with` tie and not read by the social reads; a
    merge re-points every agent-endpoint edge; erasure deletes tie-like edges and keeps attribution
    edges on the tombstone (6.2, 7); (b) convert each `AFFILIATED_WITH` edge into a tie on merge.
    Recommended: (a).
14. **Agent match candidates.** (a) a new tier-A `agent_match_candidates` table with the tie read
    rule (6.2); (b) widen 036's `match_candidates` to agent pairs. Recommended: (a): 036 has no
    tenancy and cannot hide an agent pair.

The operator's decision is recorded as a ruling claim on 7b766668. The children of 4af84e07 are
unblocked by that ruling, not by the merge of this note.

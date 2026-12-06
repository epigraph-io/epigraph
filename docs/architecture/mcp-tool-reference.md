# MCP tool reference: the mechanics behind the long descriptions

Every client that lists this server's tools pays for every tool description,
in every session, before it asks anything. So a description carries only the
caller-visible contract: the inputs and their defaults, what the call writes,
what it refuses, the response fields, and the wait/queued semantics. The
mechanics, the edge cases and the history live here, one section per tool.
Each description that has a section names it at its end
(`Details: docs/architecture/mcp-tool-reference.md#<tool>`).

The served description is the contract. Where this page and the description
differ, the description wins and this page is stale.
`crates/epigraph-mcp/tests/mcp_tool_reference_doc.rs` checks that every
description pointing here has a section of its name.
`crates/epigraph-mcp/tests/tool_description_budget.rs` is the size ratchet
the descriptions are held to.

## ingest_document_inline

Ingests a hierarchical `DocumentExtraction` (thesis -> sections -> paragraphs
-> atoms) passed in the call. It is the same writer as `ingest_document`; the
typed `extraction` makes the full shape self-documenting and needs no file
write, so it is the path for MCP-only clients.

**What it writes.** A paper node; claims at each level down to atoms;
`decomposes_to` / `section_follows` / `supports` / `contradicts` / `refines`
edges; evidence; traces; embeddings; and a CDST mass function for each atom.
The mass functions are wired after the claims commit, best-effort. Every claim
the walk writes or converges on gets a `paper -ingested_claim-> claim` record
naming the ingester and whether this ingest CREATED the claim.

**Atom mass functions on a retry.** When the post-commit wiring is lost (a
dropped connection, a failed commit), the atoms are stored without a mass
function and `claims_missing_bba` counts them. Re-ingesting the same document
as the same agent, into the same scope, gives each such atom its mass
function: `atom_bbas_backfilled` counts them, and the retry still reports
`already_ingested: true`. No ingest repairs another agent's atom. A private or
team ingest repairs only the agent's non-public atoms in the ingest's own
group, never a public atom (its mass function would be public). A retracted
mass function is never re-added. The
repair covers atom mass functions only. An epistemic edge (`supports`,
`contradicts`, ...) whose source atom had no belief when it was written stays
unwired after the retry, and `claims_missing_bba` does not count it.

**Relationship paths.** Every `relationships[].source_path` and
`target_path` must name a node of THIS extraction (zero-based indices, slash
or bracket form: `sections/0/paragraphs/1/atoms/2` or
`sections[0].paragraphs[1].atoms[2]`). One that names none (an index past
the last section, paragraph or atom) is refused with INVALID_PARAMS before
anything is written, with `wait: false` too, before the `queued` answer. The
message lists each bad path as written, as `relationships[<i>].<side>`. In the
two-phase flow, a call that carries atoms only for `new_paragraph_paths` must
also drop the relationships that name atoms of the paragraphs whose atoms it
omits: they name no node of that call, and they are refused, not skipped.

**Internal errors.** An internal error from the walk carries a correlation id,
in its message and as `data.correlation_id`; the server log line holding the
cause carries the same id. Quote it to the operator.

**Who writes it.** Every claim is authored by the calling agent: your own
OAuth agent over HTTP, where a caller with no authenticated principal cannot
write, or this server's own agent on stdio. It is owned by that agent's
personal group, or by its operator's personal group when the agent is
operator-linked. If that agent cannot write the owning group (an operator
revoked the membership, it is read-only, or it is not bound to an operator
where binding is enforced) the call returns an error and writes nothing.

**Synchronous (default: `wait` omitted or true).** After the write-authority
check the call runs the all-or-nothing walk in the request and returns the
walk's own result (`claims_ingested`, `claims_skipped_dedup`,
`relationships_created`, `authors[]`, `ingested_by`, ...). The result's `doi`
field is the document_key to query and label with.

- `claims_embedding_queued` counts the created claims whose embedding was
  QUEUED (0 when this server has no embedding provider), not vectors stored:
  embeddings are stored after the response, best-effort. `claims_embedded` is
  a deprecated alias of it.
- A failed walk (verbatim-guard mismatch, malformed axis, a rejected row) is
  returned as an error with no paper row, claims or edges written, and
  retrying is safe.
- If the connection drops or times out before the answer arrives, the walk
  may still commit: check `query_paper(document_key)`'s `claim_count` before
  treating it as failed. A retry is safe either way.

**Fire-and-forget (`wait: false`, opt-in).** After the same write-authority
check the call returns `{status: 'queued', paper_id, document_key, title}`
and a background task writes everything, the paper row included. `paper_id`
is the id that row has or will have; `title` is the title the row holds,
which an earlier ingest may have set. The task is all-or-nothing too, but a
failure reaches only the server log (nothing is written, and retrying is
safe). To confirm a queued ingest landed, compare
`query_paper(document_key)`'s `claim_count` before and after: a new document
is not found until the task commits, and `check_already_ingested` is already
true after `ingest_document_spine` or any earlier ingest of the same
document. The queued acknowledgement carries no `authors[]`.

**Idempotence and convergence.** Structural nodes (thesis, section,
paragraph) are keyed on (document title, structural path, text) and atoms on
content hash. Re-ingesting a full paper after its abstract was ingested is
safe: existing nodes are reused and only new content is written. Structural
nodes are NOT shared between documents. Atoms still converge across
documents by design: an atom another author already stored is reused, never
rewritten, and never gets your caller `labels` (only this document's `doi:`
label). If its owner group is one you cannot write, it gets none of this
document's labels.

**Labels.** An optional top-level `labels` array on the extraction (e.g. a
stage tag) is applied to every claim the call writes, in addition to the
`doi:` label. A label containing an unexpanded shell variable (`$`) is
refused synchronously, before anything is written.

**Authored records and the two-phase flow.** For AUTHORED records (an ELN
entry, a run summary, or other content with no external source to quote)
omit the top-level `source_text`: the verbatim guard is then skipped, and
this is a supported single-call path. `structure_source` and
`ingest_document_spine` are NOT required; they exist only to re-verify
EXTRACTED text byte for byte. For extracted papers, the two-phase flow
(`ingest_document_spine` first) saves LLM atomization cost.

**Axes.** By default every atom's mass function is placed on the binary
`{TRUE, FALSE}` frame. To place atoms on a genuinely multi-valued field axis
instead (an ordinal scale like `{ineffective, mild, moderate, strong}`, or a
categorical partition like `{vata, pitta, kapha}`), declare
`axis: {frame, hypotheses, label}` on a paragraph, or on a section to be
inherited by its paragraphs, with optional per-atom `axis_labels` positionally
overriding `label`. A binary opposition (safe/harmful) does NOT need an axis:
model it as a proposition on `{TRUE, FALSE}` where harm is mass on FALSE.
Frames dedupe by name, so one frame name must always mean one ordered
hypothesis list. A malformed or inconsistent axis fails the ingest rather
than silently falling back to binary (returned as an error; with
`wait: false` only the server log shows it).

**Authors.** See [Document authors](#document-authors).

**Source digest.** A Tier-1 ingest (the extraction carries `source_text`)
records the BLAKE3 (unkeyed, lowercase hex) of that exact UTF-8 text on the
paper row, inside the walk's transaction, if the row has none yet;
`query_paper` returns it as `source_digest`, with `source_digest_alg:
"blake3"` (both `null` when none is recorded). It is set once per paper row: the first Tier-1
ingest of this paper row fixes it (each scope's copy of a paper has its own
row and so its own digest). A later Tier-1 ingest of different text into the
same row still completes, the row keeps the
first digest, and the result carries `source_digest_mismatch {stored,
computed}` (with `wait: false` only the server log shows it). A Tier-2 ingest
(no `source_text`) records nothing, and so does a chunked ingest
(`source.metadata.chapter_index`): a chunk's text is not the whole document.

**Atomicity warning.** The response (the walk's result, or the `wait: false`
acknowledgement) carries `atomicity {atoms_screened, compound_atoms,
examples, note}` when some atoms appear to assert several independent things
(see `screen_claim_atomicity`). It is a warning only; nothing is refused.

## ingest_document_spine

Phase 1 of the two-phase ingest flow. It ingests a `DocumentExtraction` with
EMPTY atoms (for example the output of `structure_source`): it writes the
thesis, sections and paragraphs and ignores atom fields.

- `new_paragraph_paths` lists the paths (e.g. `sections[0].paragraphs[1]`)
  of the paragraphs that are NEW to this ingest. Atomize only those (the LLM
  cost of already-ingested paragraphs is saved), then call
  `ingest_document_inline` with atoms for those paths.
- `paragraphs_embedding_queued` counts the nodes whose embedding was QUEUED
  (0 when this server has no embedding provider), not vectors stored:
  embeddings are stored after the response, best-effort.
  `paragraphs_embedded` is a deprecated alias of it.
- Idempotent PER DOCUMENT: structural nodes are keyed on (document title,
  structural path, text), so re-running the spine on a paper whose abstract
  was already ingested returns the abstract's paragraphs in
  `paragraphs_deduped` and the new body paragraphs in `new_paragraph_paths`.
  A DIFFERENT paper that shares a section heading or a boilerplate paragraph
  does NOT dedup against it: each document owns its own spine.
- Synchronous and all-or-nothing. The nodes are authored and owned exactly as
  in [ingest_document_inline](#ingest_document_inline). On any error,
  including the write-authority refusal, no claims or edges are written and
  retrying is safe.
- It writes the paper's `processed_by` edge, so `check_already_ingested`
  reports true from here on, before any atoms exist.
- An optional top-level `labels` array is applied to every node the call
  writes, beside the document's own `doi:` label. A node another author
  already wrote is reused, never rewritten, and never gets your caller
  `labels` (only the `doi:` label): `converged_claims_caller_labels_withheld`
  counts those. `converged_claims_unlabelled` counts reused nodes that got
  none of this document's labels because their owner group is one you cannot
  write.
- Every claim the walk writes or converges on gets a
  `paper -ingested_claim-> claim` record, as in `ingest_document_inline`.
- With `source_text` it records the paper's source digest, and answers
  `source_digest_mismatch`, as in
  [ingest_document_inline](#ingest_document_inline).
- Authors: see [Document authors](#document-authors). Give the same
  `agent_id` on the spine call and on the `ingest_document_inline` call: a
  spine call without it attaches the name-derived author, which this server
  cannot replace afterwards.

## ingest_document

Ingests a `DocumentExtraction` JSON file. The path must be inside the
server's working directory. It is the same writer, with the same contract, as
[ingest_document_inline](#ingest_document_inline); everything in that section
applies, with these differences:

- A synchronous error means nothing was written, the paper row included. The
  errors are a write-authority refusal, a relationship path that names no node
  (see [ingest_document_inline](#ingest_document_inline)), the verbatim guard,
  a malformed axis, or a rejected row.
- With `wait: false` a write-authority refusal is still a synchronous error
  with nothing written. Otherwise the call returns
  `{status: 'queued', paper_id, document_key}` and the walk runs in the
  background, where any failure reaches only the server log. Confirm it
  landed by `query_paper(document_key)`'s `claim_count` rising, not by the
  paper existing.
- Re-runs converge on existing nodes, so retrying is safe.
- Authors: see [Document authors](#document-authors).

## Document authors

`ingest_document`, `ingest_document_inline` and `ingest_document_spine`
resolve `source.authors[]` the same way.

**Naming an agent.** `source.authors[].agent_id` (optional, a UUID, e.g.
from `find_agent`) makes that author exactly that existing agent. Its
`authored -> paper` edge always comes from it. Its `asserts` edges onto the
document's claims are written only when that agent is you (your write
identity) or an agent you are the human operator of. Naming anyone else
records the authorship as YOUR word (attribution `pending_countersign`; the
edge carries `ingested_by` = you): they get the authored edge and NO asserts
edge, and their agent card and `query_paper` show that authorship as
PENDING, never as theirs. The named agent, or its live operator, confirms or
declines it with `countersign_authorship`.

**Refused before any write:** an unknown id, a system identity, a role node,
an id on a placeholder name, the same id twice, an id that is another entry's
name-derived node, and a replacement (below) this server cannot make.

**Without `agent_id`** an author is the name-derived author node (reused, or
created), never another agent that shares the name. But when THIS ingester
attached an `agent_id` for the same spelling on an earlier run, that agent
stays the author (`kept_attached`). Another ingester's attachment, pending or
not, is not kept; it is only listed in `also_at_position`. A name-derived
author an operator removed from the paper is never credited again
(`retracted_name_key`, no asserts).

**Each ingester's naming is its own authored row.** Re-attaching an agent YOU
already named pending keeps your row pending (`pending_ingested_by` = you)
and writes no asserts, and another ingester's row never changes yours.
Naming someone you do not speak for is pending even when they authored the
document themselves; naming yourself or an agent you operate asserts even
when someone else named them pending. Attribution `confirmed` means your own
earlier non-pending attachment, re-named now that you no longer speak for
the agent: it stays as written and adds no asserts.

**Replacing a name-derived author.** Re-ingesting with `agent_id` and the
entry's SAME spelling REPLACES the entry's name-derived author on this
document; it never adds the agent beside it. That author's authored edge and
its asserts edges onto this document's claims are retracted (a claim another
of its papers asserts keeps its edge), and the entry reports it in
`replaced`. Those edges are administrative (an agent's edges belong to no
writer), so this server REFUSES that replacement before writing anything
and says so. The operator `ingest-document` CLI, which runs on the
maintenance connection, performs it. So in the two-phase flow give the same
`agent_id` on BOTH the `ingest_document_spine` call and the
`ingest_document_inline` call: a spine call without it attaches the
name-derived author, which this server cannot replace afterwards (a later
call without `agent_id` keeps an author attached by `agent_id`). Any other
author already at the same position (a differently spelled entry's
name-derived author included: the agent is then ADDED beside it) is left
alone and listed in `also_at_position`.

**The result's `authors[]`** reports each author:

- `agent_id`, `name`, `position`;
- `status`: `explicit` | `matched` | `created` | `ambiguous`;
- `action`: `attached_given` | `kept_attached` | `retracted_name_key` |
  `reused_name_key` | `created_name_key`;
- `attribution`: `name_derived` | `caller` | `operated_by_caller` |
  `confirmed` | `pending_countersign`;
- `asserts_claims`;
- `pending_ingested_by` (pending only), `display_name` (explicit only);
- `replaced {agent_id, authored_edges_retracted, asserts_edges_retracted}`;
- `also_at_position` (agent ids);
- `candidates [{agent_id, display_name, tier, created_at}]` and
  `candidates_truncated` (ambiguous only: other agents with the same folded
  name). To make one of them the author, re-ingest with its `agent_id` and
  the same spelling through the operator `ingest-document` CLI; this server
  refuses that replacement.

The result's `ingested_by` is this call's ingesting agent, shown apart from
the authors.

## ingest_workflow

Ingests a hierarchical `WorkflowExtraction`: it persists thesis -> phases ->
steps -> operation atoms as claim nodes, writes `executes` edges from the
workflow root to every planned claim (recording plan order), and resolves
author identities.

**Atomicity and idempotence.** All-or-nothing: on any error nothing is
written, and a refusal writes nothing. A `relationships[]` path that names no
node of the extraction is refused with INVALID_PARAMS, listing each such path,
rather than skipped. `POST /api/v1/workflows/ingest` applies the same rule and
answers 400 with the same message. Re-ingesting the same
`canonical_name` + `generation` is a no-op: it writes nothing at all, not
even the goal embedding.

**Scoping.** Thesis, phase and step claims are scoped to this
`canonical_name`, so texts another workflow already uses do not conflict.
Operation atoms are shared across workflows and documents by text. Within one
workflow, do not reuse the thesis text as a phase summary (the phase text is
the summary, or the title when the summary is empty): the two would resolve
to the same claim.

**Submitter and authority.** The workflow records its submitter, the calling
agent (your own OAuth agent over HTTP, where a caller with no authenticated
principal cannot write; this server's own agent on stdio). Over HTTP only
that submitter, its operator, an agent acting for it through a live operator
link, a live writer of the workflow's owner group, or a `claims:admin` token
whose client record still grants it `claims:admin` may later add or delete
its steps or add a generation. The last is the audited admin path: the write
is recorded as a `workflows.admin_write` security event naming the admin, and
`claims:admin` in the token alone is refused.

- A re-ingest never changes the recorded submitter. A re-ingest of a
  workflow you cannot read (a group plan outside your groups) returns no
  `workflow_id`; a new generation of a lineage you cannot read is refused
  without naming it.
- Every write admitted over HTTP through the submitter, operator or
  owner-group writer arm is recorded as a `workflows.caller_write` security
  event naming the arm, the acting agent, the human it acted for, the
  submitter, the tool, the workflow and the token. The rows themselves are
  authored by the acting agent.
- A lineage with no recorded submitter (created before batch H-b) admits over
  HTTP only a live writer of its owner group or the audited `claims:admin`
  path to add a generation to it or link a variant to it as parent, and the
  new row records no submitter either.

**Generations.** A NEW generation of a `canonical_name` that already has rows
is a generation of that lineage whether or not `parent_canonical_name` is
set: over HTTP it needs the same authority over the lineage's latest
generation and inherits its submitter, and every new generation is checked
against exactly the row it links as parent.

- A new generation links to its parent: the `parent_canonical_name` row at
  `generation - 1` when it exists, otherwise (no parent named, or this same
  lineage named at a missing generation) the highest existing generation of
  this `canonical_name` below it.
- Generation 0 starts a lineage and links no parent, so a generation-0
  extraction that names a `parent_canonical_name` is refused (invalid params,
  nothing written). A re-ingest of an existing generation-0 row still writes
  nothing and is answered as already ingested.
- A generation above 0 with no steps is refused (invalid params, nothing
  written), and so is an extraction with no thesis and no phases at any
  generation. Steps under an unrecognised key are ignored and count as no
  steps.
- Generation 0 with a thesis and no steps is accepted (the `store_workflow`
  scaffold).

**Authorship.** Every claim the call creates gets one AUTHORED edge
(agent -> claim) from the acting agent, written in the same transaction; the
claims themselves are authored by the acting agent too. A claim the call only
reuses (a step already present, an operation atom shared with another
workflow, a re-ingest) keeps its creator's edge and gets none.

**Tenancy (visibility).** The workflow row, every claim the call creates and
their `executes` edges take one tenancy.

- By default a NEW workflow is PRIVATE to its owner group: your one team
  group if you hold a live writer or admin membership of exactly one, else
  your own default group (your personal group, or your operator's for an
  operated agent).
- A new generation keeps its lineage's visibility: a public lineage stays
  public (in its group when you write it, else in your own group); a group
  lineage stays in its group, which you must write.
- To choose, pass `tenancy={"visibility":"group","owner_group_id":G}`
  (readable only by live members of G) or
  `tenancy={"visibility":"public","owner_group_id":G}` (readable by everyone,
  owned by G: the ONLY way to publish a new workflow). Either way the calling
  agent ITSELF must hold a live writer or admin membership of G (its
  operator's membership does not count), otherwise the call is refused and
  nothing is written. Declaring public on a new generation of a group-private
  lineage is refused.
- Claims the plan reuses keep their own tenancy and are listed in the
  response's `reused_items` (`{claim_id, visibility, owner_group_id}`), on a
  re-ingest too; `reused_items` is present only when `tenancy` is given. A
  plan that reuses an existing claim private to a group you do not yourself
  write is refused and writes nothing; on a re-ingest (nothing is written)
  such a claim is listed with a null tenancy.

**Embedding.** `embed=false` (default true) embeds nothing: no claim or goal
text is sent to the embedding provider.

- The opt-out is stored on the workflow row and outlives the call. A new
  generation inherits its parent's opt-out (an explicit `embed=true` does not
  clear it), and `add_step` and `evolve_step` on an opted-out workflow embed
  nothing either.
- If the opt-out cannot be recorded on the row (the calling agent may not
  update it), the ingest is refused and nothing is written.

**Authors.** Workflow authors are resolved by name only.
`source.authors[].agent_id`, which the shared author schema lists for
document ingest, is refused here (invalid params, nothing written).

## add_step

Appends or middle-inserts a step into an existing hierarchical workflow.

**Position and plan order.** `position=None` appends; `position=Some(i)`
inserts at the 0-indexed slot i of the `step_follows` chain, and the returned
`step_index` is that chain slot. Plan order for `find_workflow`,
`find_workflow_hierarchical` and the `step_index` of
`report_workflow_outcome` / `report_hierarchical_outcome` is the
`step_follows` chain, not `plan_index`.

- `plan_index` in the response is only the stored ordinal of the step's
  `executes` edge. `get_workflow_plan` reports the stored `plan_index` order;
  its `chain_order` field lists the `step_follows` chain.
- An append to a workflow whose every `executes` edge the workflow-ingest
  stamp can read is public gets one past the largest `plan_index` it can
  read, and nothing moves.
- Every other add (an insert; an append to a workflow with a non-public
  `executes` edge, or with no integer `plan_index`) is left unindexed:
  `plan_index` is null and no index changes. Plan order follows the
  `step_follows` chain, so an inserted step is at slot i there.
  `get_workflow_plan` reports the stored order and counts the step in
  `unindexed_edges`.
- The exception: when the plan's `step_follows` pairs fork or cycle (two
  generations of one `canonical_name` sharing reordered steps) there is no
  single chain, and readers fall back to stored `plan_index` order, where an
  unindexed step is listed last.

**Idempotence and atomicity.** Idempotent on `(canonical_name, step_text)`
via a deterministic claim id. All-or-nothing.

**Embedding.** The new step is embedded after the write, best-effort, and the
response's `embedded` is true only when this call stored its vector. Nothing
is embedded when the workflow, or any workflow that already executes the step
claim (an earlier generation of the same `canonical_name`), opted out with
`ingest_workflow`'s `embed=false`. `evolve_step` follows the same rule for
every workflow executing the step's lineage, and also answers `embedded`.

**Tenancy.** A step added to a group-private workflow takes the workflow
row's group, and so do its `executes` and chain edges. A step added to a
public workflow is public, owned by the workflow's group when you write it,
else by your own group. The step row is scoped to this workflow, so a step
text another workflow already uses does not conflict.

**Authority (batch H-b).** A workflow created since batch H-b records its
submitter (the calling agent: your own OAuth agent over HTTP, where a caller
with no authenticated principal cannot write; this server's own agent on
stdio).

- Over HTTP only that submitter, its operator, an agent acting for it
  through a live operator link, a live writer of the workflow's owner group,
  or a `claims:admin` token whose client record still grants it
  `claims:admin` may change it. The last is the audited admin path: the write
  is recorded as a `workflows.admin_write` security event naming the admin,
  and `claims:admin` in the token alone is refused. Anyone else is refused
  with nothing written, and the refusal names the workflow and its
  submitter, except that a workflow you cannot read is answered exactly as
  an unknown `canonical_name`.
- Over stdio (no token) this server's own agent is checked against the
  target workflow. It must read the workflow on its own stamp (a workflow it
  cannot read is refused without being named) and, for a group workflow,
  write that group. Then the recorded submitter, the submitter's operator,
  an agent acting for the submitter or for the submitter's operator through
  a live operator link, or a live writer of the workflow's owner group is
  admitted; there is no admin path without a token. A workflow with no
  recorded submitter is admitted on stdio only to a live writer of its owner
  group (reading it is not enough). Each admitted stdio write is recorded as
  a `workflows.caller_write` security event with transport `stdio` and no
  token.
- Every write admitted over HTTP through the submitter, operator or
  owner-group writer arm is recorded as a `workflows.caller_write` security
  event naming the arm, the acting agent, the human it acted for, the
  submitter, the tool, the workflow and the token. The rows themselves are
  authored by the acting agent.
- A workflow with no recorded submitter (created before batch H-b) admits
  over HTTP only a live writer of its owner group or the audited
  `claims:admin` path to change it; anyone else is refused with nothing
  written.

**Authorship.** Every claim the call creates gets one AUTHORED edge
(agent -> claim) from the acting agent, written in the same transaction; the
claims themselves are authored by the acting agent too. A claim the call only
reuses (a step already present, an operation atom shared with another
workflow, a re-ingest) keeps its creator's edge and gets none.

## delete_step

Removes a workflow step from the plan of the workflow's latest generation.
The served description carries the contract and a summary of the authority
rules; the full rules, as the description stated them before the 2026-11-29
staging trim (backlog 52ede4f1), follow verbatim.

**Authority (batch H-b).** A workflow created since then records its
submitter (the calling agent: your own OAuth agent over HTTP, where a caller
with no authenticated principal cannot write; this server's own agent on
stdio), and over HTTP only that submitter, its operator, an agent acting for
it through a live operator link, a live writer of the workflow's owner
group, or a claims:admin token whose client record still grants it
claims:admin (the audited admin path: the write is recorded as a
workflows.admin_write security event naming the admin; claims:admin in the
token alone is refused) may change it; anyone else is refused with nothing
written, and the refusal names the workflow and its submitter, except that a
workflow you cannot read is answered exactly as an unknown canonical_name.

**Over stdio.** Over stdio (no token) this server's own agent is checked
against the target workflow: it must read the workflow on its own stamp (a
workflow it cannot read is refused without being named) and, for a group
workflow, write that group; then the recorded submitter, the submitter's
operator, an agent acting for the submitter or for the submitter's operator
through a live operator link, or a live writer of the workflow's owner group
is admitted (no admin path without a token), while a workflow with no
recorded submitter is admitted on stdio only to a live writer of its owner
group (reading it is not enough); each admitted stdio write is recorded as a
workflows.caller_write security event with transport stdio and no token.

**Audit.** Every write admitted over HTTP through the submitter, operator or
owner-group writer arm is recorded as a workflows.caller_write security
event naming the arm, the acting agent, the human it acted for, the
submitter, the tool, the workflow and the token (the rows themselves are
authored by the acting agent).

**No recorded submitter.** A workflow with no recorded submitter (created
before then) admits over HTTP only a live writer of its owner group or the
audited claims:admin path to change it, and anyone else is refused with
nothing written.

## deprecate_workflow

Deprecates a workflow (and, with cascade, its lineage). The served
description carries the contract and the HTTP authority rule; the stdio rule
and the audit record, as the description stated them before the 2026-11-29
staging trim (backlog 52ede4f1), follow verbatim.

**Over stdio.** Over stdio (no token) this server's own agent is checked
against the target workflow: it must read the workflow on its own stamp (a
workflow it cannot read is refused without being named) and, for a group
workflow, write that group; then the recorded submitter, the submitter's
operator, an agent acting for the submitter or for the submitter's operator
through a live operator link, or a live writer of the workflow's owner group
is admitted (no admin path without a token), while a workflow with no
recorded submitter is admitted on stdio only to a live writer of its owner
group (reading it is not enough); each admitted stdio write is recorded as a
workflows.caller_write security event with transport stdio and no token.

**Audit.** Every write admitted over HTTP through the submitter, operator or
owner-group writer arm is recorded as a workflows.caller_write security
event naming the arm, the acting agent, the human it acted for, the
submitter, the tool, the workflow and the token (the rows themselves are
authored by the acting agent).

## report_hierarchical_outcome

Records an outcome for a hierarchical workflow run. The served description
carries the contract; the detail below was moved out of it in the
2026-11-29 staging trim (backlog 52ede4f1), verbatim where it was a sentence.

**Counters.** The rolling counters in `workflows.metadata` are `use_count`,
`success_count`, `failure_count` and `avg_variance`.

**Plan order.** When the plan's `step_follows` pairs fork or cycle (two
generations of one `canonical_name` sharing reordered steps), there is no
single chain and readers fall back to stored `plan_index` order, where an
unindexed step comes last.

**Unresolved steps.** A step that is "not visible to you" is, for example, a
group-private step outside your groups.

**Where a report lives (backlog 1b2a760b).** Any caller that reads the plan
may report, and the counters count every report, but where the report lives
depends on the caller (backlog 1b2a760b): a report from the workflow's
submitter, the submitter's operator, an agent acting for either through a
live operator link, a live writer of the workflow's owner group, or an admin
(a claims:admin token whose client record still grants it) is stored with
the workflow's own visibility and follows it; a report from any other reader
(its outcome_details and its step rows) is private to the caller's own group
(its operator's group for an operated agent), readable only by that group's
members, and a caller with no such group is refused with nothing written.
Only reports from the submitter, its operator or an admin count toward
evaluate_workflow_promotion / refresh_workflow_promotion.

**Compatibility.** `report_workflow_outcome` is the compatibility entry point
for callers that may have either `store_workflow` ids or legacy flat workflow
claim ids.

## narrow_claims

Narrows the caller's own claims through the definer
`epigraph_narrow_claims(claim_ids, to, reason)` (migration 396).

**Whose claims.** Claims the caller wrote, or that an agent the caller operates
wrote. Only a person may narrow: an operated agent or a service is refused.

**The two moves.**

- `to: "group"` takes PUBLIC claims back to their owning group. The caller
  must be a live member of that group.
- `to: "private"` takes TEAM claims back to the caller's home group.

**When it is admitted.**

- When no current reader loses the claim (`admitted_by: no_reader_loses`), or
- inside the undo window (48 hours by default) of the caller's OWN
  `publicize_claims` or `share_claims_with_team` of those same claims
  (`admitted_by: undo_window`), and only while nobody outside the narrower
  audience has built on them since: a BBA, a challenge, a signed edge, a
  writer-owned row.

Anything else is refused and nothing changes: `SHR11` when readers would lose
the claim (an operator narrows it), `SHR13` when it was built on. Leaving
public always removes readers, so it needs the undo window or an operator.
Sealed claims are refused.

**What moves.** All or nothing. Evidence, BBAs and traces narrow with the
claims; edges are narrowed, never widened. Audited as one `claim.narrowed`
security event carrying the caller's reason.

**Response.** `{results: [{claim_id, outcome: narrowed, readers_losing,
admitted_by: no_reader_loses | undo_window}]}`.

## find_agent

The mechanics behind the card fields `find_agent` describes. The rule for who
is shown a PERSON by name is in the description itself.

**Matching.** Names are case-, accent- and punctuation-folded (Jean-Pierre =
jean pierre, O'Brien = OBrien).

**`kind` evidence.** `kind` is derived from evidence the reader may see:

- a registered human, shown to that human, to admins and, among readers it is
  named to, when it holds a disclosed role or is some card's
  `operator_human`;
- an LLM model on a visible profile;
- a binding to a human;
- the system registry;
- the ingest's name-derived author key.

**`counts`.**

- `authored_papers`: papers it authored, not awaiting its countersignature.
- `pending_authored_papers`: papers an ingester named it on that await its
  countersignature, with no other authorship.
- `asserted_claims`: claims it filed, plus those an ingest naming it as an
  author attributes to it. The authorship, paper assertion and attribution
  are written by ingests of one principal; another ingest of the same DOI
  credits it nothing.

Each is counted once, over in-force edges with the ingest-written marker only,
which no other writer can set (older unbackfilled edges do not count). A
person's counts include its `linked_identities`' rows. Counts run only over
what the reader can read, and are capped at 10000 with `capped=true`.

## retract_claim

Retires a claim as RETRACTED by a named current claim (backlog 5f0c974a,
migration 398), without writing new content and without a `supersedes` link:
`supersedes` means a revision, so restating a claim is `supersede_claim`, and
one claim restating another is `mark_duplicate`. HTTP twin:
`POST /api/v1/claims/{id}/retract` (body `retracted_by`, `reason`).

**What it writes**, on one transaction stamped with the caller's authority:

- the claim's row: `is_current = false`, both vectors dropped, and the typed
  retirement record `retired_kind = 'retraction'`, `retired_into` = the
  retracting claim, `retired_by` and `retired_at` (stamped by the database:
  the session principal, or the caller on a `claims:admin` borrow, and its
  clock, whatever the statement supplied);
- one `retracted_by` edge, claim -> retracting claim, attested with the
  server's key, whose `properties.retraction` records `retracted_by_agent`,
  `tool`, `reason` and `retracted_at`.

The retracting claim is untouched, and no claim is created.

**Refusals** (nothing written): the claim names itself; an empty reason;
either claim missing or unreadable (both answered `claim <id> not found`, so
the answer is no existence oracle); the claim already retired; the retracting
claim not current; the retracting claim neither public nor in a group the
acting session writes (FA04). The acting session is the caller's, or on the
`claims:admin` borrow this server agent's stamp, so a borrowing caller may name
a private claim it can only read when the server agent writes its group.

**Who may.** Scope `claims:write`, and write authority over the group that
owns the retracted claim (admin or writer membership; authorship alone is not
enough), or `claims:admin` for a claim the caller can read in a group this
server agent writes. A readable claim the caller may not retire is refused
with `data.error = "not_owner"`, `data.rule = "not_claim_writer"`. A
`claims:admin` caller on a claim it does not write acts on this server agent's
stamp, as `supersede_claim` does. The HTTP twin has no borrow: it acts on the
caller's own stamp, so there `claims:admin` does not reach a claim in a group
the caller does not write (as for `supersede` and `mark_duplicate`); use this
tool for that case.

**The cascade** (cause `retraction`) is administrative: the mass functions
the retracted claim's outgoing edges contributed to current claims are
invalidated and those claims' belief re-derived (nothing moves, nothing is
re-minted). A server that holds the maintenance connection applies it with
the act; one that does not reports `cascade.status = "deferred"`, and the
replay timer applies it.

**Reading it back.** `get_claim` on a retracted claim returns
`is_current = false` and a `retirement` object: `kind` (`"retraction"`),
`retired_at`, and `retired_into` (the retracting claim) only when the caller
may read that claim; a public retracted claim may point at a claim private to
a group, and its id is not disclosed outside it. The typed record is the
authority. The `retracted_by` edge is its traversable copy, and a later
supersession or dedup of the retracting claim may re-point that edge onto its
successor while `retired_into` keeps naming the claim the retraction was made
against.

## resolve_backlog_item

Retires a backlog claim in one call.

**What it writes.**

- A resolution claim, through the canonical `submit_claim` pipeline:
  idempotent create, Evidence, ReasoningTrace, DERIVED_FROM / HAS_TRACE /
  AUTHORED edges, DS auto-wire and an embedding. Its content is prefixed
  `Resolves <original_id>: ` and it is labelled `resolved`. It takes the
  original's visibility: a public item gets a public resolution, and a
  group-private item gets a resolution in that group.
- One `basis -justifies-> resolution` edge for each id in `basis_claim_ids`.
  A basis you cannot read is refused, never silently dropped, and the item
  itself cannot be its own basis. The direction lets a retraction of a basis
  be reverse-queried to find the closures resting on it. It does not reopen
  anything by itself.
- The labels `resolved` and `scan-pending` on the original, which keeps
  `backlog`. The original stays `is_current = true` with `supersedes = None`:
  retirement is label-side, not lineage-side.

**Atomicity.** The resolution claim, its `justifies` edges and the original's
labels commit together on one transaction stamped with the calling agent's
write authority, or nothing is written and the call fails (a retry is safe).
Only the resolution claim's embedding runs after the commit, best-effort.

**Authority.** The original must be owned by a group the calling agent can
write. A token with a live `claims:admin` grant on its own client record may
retire another group's item: the resolution claim and its edges are still the
admin's own, in the admin's own group, and only the original's labels are
written through the audited admin path. That path records the admin as
principal and writes a `claims.admin_write` row to `security_events`. On an
`--allow-unauthenticated-http` listener the injected context carries
`claims:admin` but no client record, so a claim owned by a group this server
cannot write is refused there (`ADM02`) with nothing written.

**The observation lifecycle (backlog fdee7d79).** A resolution says a fix was
made; it does not show that the fix took effect. So the original moves
through three states:

```
resolved  ->  scan-pending  ->  observed:yes | observed:partial | observed:no
```

- `scan-pending` is written by this tool, in the same transaction as
  `resolved`. It means the fix has not yet been checked against the running
  system.
- A later check, outside this server, replaces `scan-pending` with one
  `observed:*` label through `update_labels`: `observed:yes` (the fix took
  effect), `observed:partial` (some of it did), or `observed:no` (it did not).
  The check that writes `observed:no` also files a new backlog item.
- `resolved` stays on the item in every state, so the open-backlog query
  (`labels = ["backlog"]`, `exclude_labels = ["resolved"]`) is unchanged. The
  items awaiting a check are `labels = ["resolved", "scan-pending"]`.
- Only the backlog item is labelled `scan-pending`, never the resolution
  claim, so that query never returns resolutions.
- Only this tool adds `scan-pending`. An item retired by adding `resolved`
  some other way (`update_labels`, the HTTP labels route) is not queued for
  a check, and nothing here removes `scan-pending` when `resolved` is
  removed or reconciles it with an existing `observed:*` label (resolving an
  already-observed item again adds `scan-pending` beside that label). The
  check that consumes this label owns those cases.

## query_claims

Queries claims by belief-score range, newest first. The served description
carries the contract; the paging caveat below was moved out of it in the
2026-11-30 staging trim (backlog 52ede4f1), verbatim, and the `created_before`
parameter's own schema text states it too.

**Paging under writes.** Offsets are positional: a claim created or
back-dated into the window mid-walk shifts later pages, repeating or skipping
one row; narrow created_before to a past instant for a stable walk.

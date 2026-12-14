# MCP tool reference: the mechanics behind the tool descriptions

MCP clients use progressive disclosure: an agent loads a tool's description
only when it looks that tool up, so a description is not held to a tight
length. It must be properly descriptive: the caller-visible contract, meaning
the inputs and their defaults, what the call writes, what it refuses, the
response fields, and the wait/queued semantics. The mechanics, the edge cases
and the history live here, one section per tool, because they are not the
contract. Each description that has a section names it at its end
(`Details: docs/architecture/mcp-tool-reference.md#<tool>`).

The served description is the contract. Where this page and the description
differ, the description wins and this page is stale.
`crates/epigraph-mcp/tests/mcp_tool_reference_doc.rs` checks that every
description pointing here has a section of its name.
`crates/epigraph-mcp/tests/tool_description_budget.rs` holds the descriptions
to loose backstops against runaway text, 3,000 characters per tool with no
exceptions and 200,000 in total (operator ruling b5a6b4b5). They are not a
ratchet and are not lowered toward the measured size. Earlier trims held the
descriptions to tighter caps (1,500 per tool and 100,000 in total on
2026-12-14); the text each trim took out is kept verbatim in the tool's
section below.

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

**Confidence range.** A paragraph `confidence` outside 0.0-1.0 (and, from a
Rust caller, NaN or an infinity) is refused with INVALID_PARAMS naming its
path (`sections[<i>].paragraphs[<j>].confidence`) before anything is written,
with `wait: false` too. It used to be clamped silently. These tools refuse the
same way: `submit_claim` (and `batch_submit_claims`, `resolve_backlog_item`)
`confidence`, `memorize` `confidence`, `update_with_evidence` `strength`,
`consolidate_claims` `confidence`, `store_workflow` `confidence`,
`ingest_workflow` step `confidence`, `submit_ds_evidence` `reliability` (when
no `evidence_type` is given), `supersede_claim` `truth_value` and
`suggest_alternative_sets` `min_pair_strength`. On REST, `POST /claims`,
`POST /conventions`, `POST /workflows`, `POST /workflows/ingest` and the
`min_truth` of `GET /agents/:id/claims` and `GET /policies/network` answer 400.
The `min_truth` read filters of `query_claims`, `traverse` and `recall` do not
check their range yet.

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

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Ingest a hierarchical DocumentExtraction passed INLINE (thesis -> sections ->
paragraphs -> atoms): like ingest_document, but the typed `extraction` is in
the call, not a file path. Writes a paper node, claims at each level, their
edges, evidence, traces, embeddings and atom mass functions, authored by the
calling agent (your OAuth agent over HTTP; this server's agent on stdio) and
owned by its personal group (its operator's when operator-linked). If that
agent cannot write the owning group the call errors and writes nothing.
SYNCHRONOUS by default (wait omitted or true): the all-or-nothing walk runs in
the request and returns its result (claims_ingested, relationships_created,
authors[], ...; `doi` is the document_key) or its error (verbatim guard,
malformed axis, a rejected row) with nothing written. claims_embedding_queued
counts embeddings QUEUED (0 when this server has no embedding provider), not
vectors stored. If the connection drops first, the walk may still commit:
check query_paper(document_key)'s claim_count; a retry is safe. wait: false
(opt-in) returns {status: 'queued', paper_id, document_key, title} and runs
the walk in the background, where a failure reaches only the server log:
confirm by claim_count rising. Idempotent per document. Optional `labels` go
on every claim this call writes (a `$` in one is refused). Omit source_text
for AUTHORED records (no verbatim guard; one call suffices); for extracted
papers run ingest_document_spine first. A paragraph or section `axis` puts
atoms on a multi-valued frame, not {TRUE, FALSE}. source.authors[].agent_id
names an existing agent: one you do not speak for is pending_countersign, and
this server refuses to replace a name-derived author, so give spine and inline
the same agent_id. The result may carry an atomicity warning. Details:
docs/architecture/mcp-tool-reference.md#ingest_document_inline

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

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Phase 1 of the two-phase ingest flow. Ingests a DocumentExtraction with EMPTY
atoms (e.g. output of structure_source): writes thesis, sections and
paragraphs and ignores atoms. Returns new_paragraph_paths, the paths (e.g.
'sections[0].paragraphs[1]') of paragraphs NEW to this ingest, and
paragraphs_deduped for the ones already there: atomize only the new
paragraphs, then call ingest_document_inline with atoms for those paths.
paragraphs_embedding_queued counts the nodes whose embedding was QUEUED (0
when this server has no embedding provider), not vectors stored
(paragraphs_embedded is a deprecated alias). Idempotent PER DOCUMENT:
structural nodes are keyed on (document title, structural path, text), so a
re-run reuses this document's nodes; a different paper sharing a heading or
boilerplate paragraph does NOT dedup against it. SYNCHRONOUS and
all-or-nothing: the nodes are authored by the calling agent (your OAuth agent
over HTTP; this server's agent on stdio) and owned by its personal group (its
operator's when operator-linked); on any error, including a refusal because
that agent cannot write the owning group, nothing is written and retrying is
safe. It writes processed_by, so check_already_ingested is true from here on,
before any atoms exist. Optional `labels` on the extraction go on every node
this call writes, beside the doi: label; a node another author already wrote
is reused and does not get them (converged_claims_caller_labels_withheld
counts those; converged_claims_unlabelled counts reused nodes in groups you
cannot write, which get no labels). source.authors[].agent_id names an
existing agent, as in ingest_document_inline: give the SAME agent_id here and
on the inline call, because a spine call without it attaches the name-derived
author, which this server cannot replace afterwards. Details:
docs/architecture/mcp-tool-reference.md#ingest_document_spine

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

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Ingest a hierarchical DocumentExtraction JSON file (thesis -> sections ->
paragraphs -> atoms; the path must be inside the server's working directory).
Same writer and same contract as ingest_document_inline: a paper node, claims
at each level, their edges, evidence, traces, embeddings and atom mass
functions, authored by the calling agent and owned by its personal group (its
operator's when operator-linked). SYNCHRONOUS by default (wait omitted or
true): the call runs the all-or-nothing walk in the request and returns the
walk's own result (claims_ingested, relationships_created, authors[], ...;
`doi` is the document_key) or its error (a write-authority refusal, verbatim
guard, malformed axis, a rejected row), and an error means nothing was
written, the paper row included. claims_embedding_queued counts the created
claims whose embedding was QUEUED (0 when this server has no embedding
provider), not vectors stored (claims_embedded is a deprecated alias). If the
connection drops before the answer arrives, the walk may still commit: check
query_paper(document_key)'s claim_count before treating it as failed. wait:
false is the fire-and-forget opt-in: a write-authority refusal is still a
synchronous error with nothing written; otherwise the call returns {status:
'queued', paper_id, document_key} (no authors[]) and the walk runs in the
background, where any failure reaches only the server log, so confirm it
landed by query_paper(document_key)'s claim_count rising, not by the paper
existing. Re-runs converge on existing nodes, so a retry is safe.
source.authors[].agent_id names an existing agent, with the same rules as
ingest_document_inline (one you do not speak for is pending_countersign; this
server refuses to replace a name-derived author). The result may carry an
atomicity warning. Details:
docs/architecture/mcp-tool-reference.md#ingest_document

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

**What `get_claim` shows after a replacement.** A claim's `authored_by`
names, as its primary authors, the authors its creating ingest RECORDED when
it created the claim, and a replacement does not rewrite that record. The
replacing author's authored edge names the author it replaced
(`properties.replaces_author`, a reserved key only the operator replacement
writes). `authored_by` lists the replacing author in the replaced one's
place when both of these hold:

- the creating ingest's own authored edge of the replaced (recorded) author
  was retracted, and no edge of that author by that ingest is in force;
- the replacing author's edge is in force and written by an ingest that
  recorded the claim through the document;
- the replacing author's edge was written at or after the latest retraction
  of the creating ingest's edges of the replaced author. The replacement
  writes it in the transaction that retracts them, so an edge written
  earlier records an older state and is no replacement.

When the replacing ingest did not speak for the new author, its edge awaits
that author's countersignature: the author is listed under `pending_authors`,
never as primary, and moves to `paper.authors` once it confirms with
`countersign_authorship`.

`replaces {id, display_name}` (the replaced author) is shown on the replacing
author's entry to a privileged session only (maintenance, or an elevated
admin), like `replaces_author` on the edge itself: the edge key ties the
replacing agent to the replaced name-derived node's name. It is withheld from
every other reader, whoever the replacing author is, so its absence marks no
one. Withholding the field does not hide that a replacement happened: the
replacing author's `position` and its place among the primary authors are
shown to every reader who can read the claim, as the replacement's retracted
and added edges were before.

A `replaces_author` naming an author whose edge is still in force, an
author the record never named, or an author whose edge was retracted after
it was written changes nothing: the author whose edge carries it is listed
as it would be without the key, under `added_authors`, or under
`pending_authors` while its edge awaits its countersignature.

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
answers 400 with the same message. A step `confidence` outside 0.0-1.0 is
refused the same way on both, naming `phases[<i>].steps[<j>].confidence`; it
used to be clamped. Re-ingesting the same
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
Each named author gets an `agent -asserts-> claim` edge onto every claim of
the workflow, with `properties.source = "workflow_attribution"`. Those are
unverified NAMES: they carry no ingest-written marker, no ingest record and
no countersign state, so no agent card counts them in `asserted_claims`, no
claim's `authored_by` lists them, and the operator ingest-marker backfill
never stamps them. The agent that called is recorded by its own `AUTHORED`
edge on each claim the call created; the card's counts do not read that
edge either.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Ingest a hierarchical WorkflowExtraction: persists thesis -> phases -> steps
-> operation atoms as claims, with `executes` edges from the root to every
planned claim (plan order). All-or-nothing: an error or refusal writes
nothing. Re-ingesting an existing canonical_name+generation writes nothing.
Thesis, phase and step claims are scoped to this canonical_name (atoms are
shared by text); never reuse the thesis as a phase summary. The caller (OAuth
agent over HTTP; this server's agent on stdio) is recorded as submitter and
authors each claim it creates (one AUTHORED edge). Over HTTP only the
submitter, its operator or delegate, a live owner-group writer, or the audited
claims:admin path may later change it or add a generation. A new generation
links to its parent: the parent_canonical_name row at generation - 1 when it
exists, otherwise the highest existing generation of this canonical_name below
it, unless parent_canonical_name names another lineage (then no parent).
Naming a parent at generation 0 is refused. A generation above 0 with no steps
is refused, and so is an extraction with no thesis and no phases. Generation 0
with a thesis and no steps is accepted (the store_workflow scaffold). TENANCY:
a NEW workflow is PRIVATE to its owner group by default (your one team group,
else your default group); a new generation keeps its lineage's visibility.
Pass tenancy={visibility: group|public, owner_group_id: G} to choose; the
caller itself must be a live writer or admin of G. public alone publishes a
new workflow, and is refused on a new generation of a group-private lineage.
Reusing a claim private to a group you do not write is refused; reused claims
are listed in reused_items when tenancy is given. embed=false (default true)
embeds nothing. Authors resolve by name; source.authors[].agent_id is refused.
Details: docs/architecture/mcp-tool-reference.md#ingest_workflow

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

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Append or middle-insert a step into an existing hierarchical workflow.
`position=None` appends; `position=Some(i)` inserts at the 0-indexed slot i of
the `step_follows` chain, and the returned step_index is that chain slot. Plan
order for find_workflow, find_workflow_hierarchical and the step_index of
report_workflow_outcome / report_hierarchical_outcome is the step_follows
chain, not plan_index; plan_index in the response is only the stored ordinal
of the step's executes edge (null when left unindexed: every insert, and an
append to a workflow with a non-public executes edge or no integer
plan_index), while get_workflow_plan reports the stored plan_index order (its
chain_order field lists the step_follows chain). Where the plan's step_follows
pairs fork or cycle there is no single chain, and readers fall back to stored
plan_index order. Idempotent on `(canonical_name, step_text)` via
deterministic claim ID. All-or-nothing. The step takes the workflow's tenancy:
a group-private workflow's group, or public for a public workflow. The step is
scoped to this workflow. AUTHORITY: over HTTP only the workflow's recorded
submitter, its operator, an agent acting for it through a live operator link,
a live writer of the owner group, or a claims:admin token whose client record
still grants it (the audited admin path) may change it; anyone else is refused
with nothing written, and a workflow you cannot read is answered exactly as an
unknown canonical_name. On stdio this server's own agent must read the
workflow (and write a group workflow's group) and hold one of the same roles;
no admin path. Admitted writes are audited. The calling agent (your OAuth
agent over HTTP; this server's agent on stdio) authors every claim the call
creates, with one AUTHORED edge each; a claim it only reuses keeps its
creator's edge. Details: docs/architecture/mcp-tool-reference.md#add_step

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

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Remove a workflow step from the plan of the workflow's latest generation, by
step_lineage_id. The latest generation's executes edge into the step is
retired (valid_to set): find_workflow, find_workflow_hierarchical,
get_workflow_plan, the outcome reports' step_index and add_step's position no
longer count it, so the steps after it move up one slot. The step claim itself
is not changed (its truth_value is belief, and older generations that share
the claim keep it in their plans); history is preserved. A repeat call on a
step the plan no longer runs is an error. The step_follows chain is kept
whole: the steps before and after the removed one are linked with a new
step_follows edge, so they keep their order. add_step with the same text puts
the step back at the position it is given (its old step_follows edges are
removed first; refused, with nothing written, when they cannot be removed or
another generation's shared edges would place it elsewhere). The response
lists the retired edge ids (retired_edge_ids). Besides the authority below,
the caller must write the workflow's owner group or the group that owns the
executes edge; otherwise it is refused with nothing written. AUTHORITY: over
HTTP only the workflow's recorded submitter, its operator, an agent acting for
it through a live operator link, a live writer of the owner group, or a
claims:admin token whose client record still grants it (the audited admin
path) may change it (a workflow with no recorded submitter: only a live
owner-group writer or the admin path); anyone else is refused with nothing
written, and a workflow you cannot read is answered exactly as an unknown
canonical_name. On stdio this server's own agent must read the workflow (and
write a group workflow's group) and hold one of the same roles; no admin path.
Admitted writes are audited. Details:
docs/architecture/mcp-tool-reference.md#delete_step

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

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included.

Deprecate a workflow (and, with cascade, its lineage), all-or-nothing. With
cascade, a hierarchical lineage that has a generation you cannot read (private
to a group you are not in) is refused with nothing written, never deprecated
in part. A flat workflow claim gets truth 0.05 and is_current=false (cascade
follows its variant_of / supersedes claims), and a `workflows` row sharing its
id is retired with it (`retired_at`; the row's truth_value is not changed).

A hierarchical workflow id (what store_workflow, ingest_workflow,
find_workflow and find_workflow_hierarchical return) retires the workflow as a
unit: its `workflows` row gets `retired_at` (its truth_value, which is belief,
is not changed; find_workflow_hierarchical hides a retired row unless
min_truth is at or below 0.05, and flags a retired lineage head
`lineage_head_deprecated`), and its thesis, phase and step claims are retired
(truth 0.05, is_current=false, embeddings removed) unless another live
workflow still executes them, in which case they are kept and listed in
kept_shared_claim_ids; operation atoms are never retired, since their ids are
shared globally.

With cascade, every later generation or variant linked to it as parent is
deprecated in the same call. A fork under another canonical_name that you
cannot read (private to a group you are not in; for a flat workflow claim, any
variant you cannot read) belongs to its own group: the cascade neither
deprecates it nor reports it, and it does not make the cascade refuse; that
group's members deprecate it.

Over HTTP a hierarchical workflow can be deprecated only by its submitter, the
submitter's operator, an agent acting for the submitter or for the submitter's
operator through a live operator link, a live writer of its owner group, or a
claims:admin token whose client record still grants it claims:admin (the
audited admin path, recorded as a workflows.admin_write security event); a
workflow with no recorded submitter (created before batch H-b) only by a
writer of its owner group or through that admin path; a refusal writes
nothing. On stdio this server's own agent must read the workflow (and write a
group workflow's group) and hold one of the same roles; no admin path.

Admitted writes are audited. The response lists only what changed:
deprecated_ids (workflow ids whose state changed; a re-run lists none) and
retired_claim_ids. An id that is neither a claim you can read nor a workflows
row is an error. Known limitation: a retired thesis, phase or step claim is
not revived when a later generation or add_step reuses its exact text, so that
workflow then executes a non-current claim.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Deprecate a workflow (and, with cascade, its lineage), all-or-nothing. With
cascade, a hierarchical lineage with a generation you cannot read is refused
with nothing written. A flat workflow claim gets truth 0.05 and
is_current=false (cascade follows its variant_of / supersedes claims), and a
`workflows` row sharing its id is retired with it. A hierarchical workflow id
retires the workflow as a unit: its row gets `retired_at` (its truth_value is
not changed; find_workflow_hierarchical hides it unless min_truth <= 0.05 and
flags a retired head `lineage_head_deprecated`), and its thesis, phase and
step claims are retired (truth 0.05, is_current=false, embeddings removed)
unless another live workflow still executes them (kept_shared_claim_ids);
operation atoms are never retired. With cascade, every later generation or
variant naming it as parent goes too. A fork under another canonical_name that
you cannot read belongs to its own group: the cascade neither deprecates it
nor reports it, and it does not make the cascade refuse. AUTHORITY: over HTTP
only the workflow's recorded submitter, its operator, an agent acting for it
through a live operator link, a live writer of the owner group, or a
claims:admin token whose client record still grants it (the audited admin
path) may change it (a workflow with no recorded submitter: only a live
owner-group writer or the admin path); anyone else is refused with nothing
written. On stdio this server's own agent must read the workflow (and write a
group workflow's group) and hold one of the same roles; no admin path.
Admitted writes are audited. The response lists only what changed:
deprecated_ids and retired_claim_ids. An id that is neither a claim you can
read nor a workflows row is an error. A retired claim is not revived when a
later generation or add_step reuses its text. Details:
docs/architecture/mcp-tool-reference.md#deprecate_workflow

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

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included.

Record an outcome for a hierarchical workflow run by workflows-table id.
success=true means the workflow's goal was achieved (every gate and check
passed), not merely that every step ran; a run whose gates or checks failed is
success=false. Updates the rolling counters in workflows.metadata and writes
one behavioral_executions row per step_execution, with step_index mapped to
the workflow's steps in original PLAN order (the order find_workflow /
find_workflow_hierarchical list them: the step_follows chain, so a step
add_step inserted at slot i is step i; when the plan's step_follows pairs fork
or cycle, there is no single chain and readers fall back to stored plan_index
order).

Writes no evidence and changes no belief. All-or-nothing (the counters and
every step row commit together): an error (including a step row the database
refuses) writes nothing and step_executions_written always equals the number
of step_executions sent; a `quality` outside [0, 1] is refused before anything
is written. NOT idempotent: each successful call adds to the counters and
rows; do not retry one that succeeded (a failed call wrote nothing and can be
retried).

Each step_index is resolved against the steps YOU can read: one that is out of
range, whose step is not visible to you, or whose step you can read but whose
position in the plan cannot be established from the steps you can read, is
stored with a null step_claim_id, and the response lists it in
unresolved_step_indices with a warning (the three causes are not told apart).
A non-blank goal_text is embedded onto every step row (best-effort), feeding
find_workflow's behavioral affinity.

Where a report lives depends on the caller (backlog 1b2a760b): one from the
submitter, its operator, an agent acting for either, an owner-group writer or
an admin keeps the workflow's visibility; one from any other reader is private
to the caller's own group (refused if it has none). Only the submitter's, its
operator's or an admin's reports count toward evaluate_workflow_promotion /
refresh_workflow_promotion. A caller that can read none of its steps (no step
executes edge; a visible thesis, phase or shared operation atom does not
count, so a plan with no steps is refused to every caller) gets the same
not-found error as an unknown id, and nothing is written.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Record an outcome for a hierarchical workflow run by workflows-table id.
success=true means the workflow's goal was achieved (every gate and check
passed), not merely that every step ran; a run whose gates or checks failed is
success=false. Updates the rolling counters and writes one
behavioral_executions row per step_execution, step_index mapped in PLAN order:
the step_follows chain, so a step add_step inserted at slot i is step i (when
the pairs fork or cycle, readers fall back to stored plan_index order). Writes
no evidence and changes no belief. All-or-nothing: an error (including a step
row the database refuses) writes nothing; a `quality` outside [0, 1] is
refused before anything is written. NOT idempotent: do not retry a call that
succeeded. A step_index that is out of range, whose step is not visible to
you, or whose position in the plan cannot be established from the steps you
can read is stored with a null step_claim_id and listed in
unresolved_step_indices with a warning (the three causes are not told apart).
A non-blank goal_text is embedded onto every step row (best-effort). A report
from the submitter, its operator or delegate, an owner-group writer or an
admin keeps the workflow's visibility; any other reader's is private to its
own group (refused if it has none); only the submitter's, its operator's or an
admin's count toward promotion. A caller that can read none of its steps (no
step executes edge; a visible thesis, phase or shared operation atom does not
count, so a plan with no steps is refused to every caller) gets the same
not-found error as an unknown id, and nothing is written. Details:
docs/architecture/mcp-tool-reference.md#report_hierarchical_outcome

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

The mechanics behind the card fields `find_agent` describes. The description
states the rule for who is shown a PERSON by name in short; the full rule is in
the text it carried before the 2026-12-05 trim, at the end of this section.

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
which no other writer can set (older unbackfilled edges and
`workflow_attribution` author names do not count). A
person's counts include its `linked_identities`' rows. Counts run only over
what the reader can read, and are capped at 10000 with `capped=true`.

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included.

Find a person, an LLM agent or a system identity by NAME (or by exact ORCID /
ROR id). Case-, accent- and punctuation-folded (Jean-Pierre = jean pierre,
O'Brien = OBrien); an ORCID matches with or without hyphens or the orcid.org
prefix; ranked orcid/ror > exact > prefix (of the name or one of its words) >
similar (trigram), then oldest first.

A PERSON (a human principal) is named only to readers the rule admits: the
person itself, admins, its team and community co-members, everyone once it
opted in (set_profile_visibility) or once it, or an agent while bound to it,
made a public assertion (a claim, a challenge, an assessment of a claim or a
document ingest), anyone who can read a claim one of them filed while bound,
and anyone who can read a paper whose authorship one of them countersigned; to
anyone else it reads exactly as a nameless OAuth service principal
(display_name its oauth:<client row id> placeholder, kind unknown, no roles),
never found by its name, prefix or ORCID (only by that placeholder, as a
service principal is), and never counted in candidates_truncated by its name.

Each result carries what tells same-named agents apart: id, display_name, kind
(human / llm_agent / system / role / ingest_author / unknown, from evidence
you may see: a registered human (shown to that human, admins and, among
readers it is named to, when it holds a disclosed role or is some card's
operator_human), an LLM model on a visible profile, a binding to a human, the
system registry, the ingest's name-derived author key), kind_evidence, roles
(open assignments of non-elevating, non-audit roles, plus your own),
role_attachments (roles the agent is attached to, not detached and inside
their window now, a roster rather than the admitting set; shown only to the
agent, its live human and maintenance sessions), orcid / ror_id (when the
profile is visible to you), operator_human ({id, display_name} of the human it
is bound to by its live operator link, else its unrevoked client allowance,
never an OPERATED_BY edge: the id shown to every reader, the name only to
readers that human is named to (else its placeholder); null once retired or
revoked; model and prompt are not on the card), linked_identities (on a
person, shown to readers it is named to: ingest author records an admin linked
to it, each folded into its result; get_agent still returns a record's own
card), created_at, and counts (authored_papers: papers it authored, not
awaiting its countersignature; pending_authored_papers: papers an ingester
named it on that await its countersignature, with no other authorship;
asserted_claims: claims it filed plus those an ingest naming it as an author
attributes to it, the authorship, paper assertion and attribution written by
ingests of one principal (another ingest of the same DOI credits it nothing);
each counted once; only in-force edges with the ingest-written marker, which
no other writer can set (older unbackfilled edges do not count); a person's
include its linked_identities' rows; only over what you can read, capped at
10000 with capped=true), plus tier and score. kind and role filters apply
before the limit; candidates_truncated=true means more than 200 agents
matched, so narrow the name.

Matches display_name as written (an email-shaped name too); never properties
or contact fields (full_name, email, affiliations). Same rules as GET
/api/v1/agents/search.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Find a person, an LLM agent or a system identity by NAME (or by exact ORCID /
ROR id). Case-, accent- and punctuation-folded; an ORCID matches with or
without hyphens or the orcid.org prefix; ranked orcid/ror > exact > prefix >
similar (trigram), then oldest first. A PERSON is named only to readers the
visibility rule admits (itself, admins, co-members, everyone once it opted in
with set_profile_visibility or made a public assertion, readers of what it
filed or countersigned); to anyone else it reads as a nameless service
principal (display_name oauth:<client row id>, kind unknown, no roles) and is
never found by its name or ORCID. Each result: id, display_name, kind (human /
llm_agent / system / role / ingest_author / unknown, from evidence you may
see), kind_evidence, roles, role_attachments (shown only to the agent, its
live human and maintenance sessions), orcid / ror_id (visible profile only),
operator_human {id, display_name} (its live operator link, else its client
allowance; never an OPERATED_BY edge), linked_identities (on a person),
created_at, counts (authored_papers, pending_authored_papers, asserted_claims;
only over what you can read, capped at 10000 with capped=true), tier and
score. kind and role filters apply before the limit; candidates_truncated=true
means more than 200 matched, so narrow the name. Matches display_name only,
never contact fields. Same rules as GET /api/v1/agents/search. Details:
docs/architecture/mcp-tool-reference.md#find_agent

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

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Retire a backlog claim in one call. Submits a resolution claim through the
submit_claim pipeline (content prefixed 'Resolves <original_id>: ', labeled
['resolved']), then adds the labels 'resolved' and 'scan-pending' to the
original (keeping 'backlog'; the original stays current and is not
superseded). Optional basis_claim_ids: the claims that justified the closure,
each recorded as a `basis -justifies-> resolution` edge so a later retraction
of a basis can be reverse-queried to find the closures resting on it (nothing
is reopened automatically). Returns {resolution_claim_id, original_id,
original_labels, basis_claim_ids, basis_edge_ids}. All-or-nothing on the write
authority of the calling agent (your own OAuth agent over HTTP, where a caller
with no authenticated principal cannot write; this server's own agent on
stdio): the resolution claim, its edges and the original's labels commit
together, or nothing is written and a retry is safe. An original owned by a
group you cannot write is refused, unless your token holds a live claims:admin
grant: then the resolution claim is still yours, in your own group, and only
the original's labels are written through the audited admin path. Only the
resolution claim's embedding runs after commit, best-effort. LIFECYCLE:
resolved -> scan-pending -> observed:yes|partial|no. 'scan-pending' means the
fix has not yet been checked against the running system; a later check outside
this call replaces it via update_labels with observed:yes (it took effect),
observed:partial or observed:no, and observed:no files a new backlog item.
'resolved' stays in every state, so open-backlog queries
(exclude_labels=['resolved']) are unaffected. Details:
docs/architecture/mcp-tool-reference.md#resolve_backlog_item

## query_claims

Queries claims by belief-score range, newest first. The served description
carries the contract; the paging caveat below was moved out of it in the
2026-11-30 staging trim (backlog 52ede4f1), verbatim, and the `created_before`
parameter's own schema text states it too.

**Paging under writes.** Offsets are positional: a claim created or
back-dated into the window mid-walk shifts later pages, repeating or skipping
one row; narrow created_before to a past instant for a stable walk.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Query epistemic claims by belief-score range (min_truth / max_truth), newest
first. The score is the claim's Dempster-Shafer pignistic probability when it
has DS state, else its authored truth_value: the same score recall's min_truth
gates on, so a claim refuted by epistemic edges is found by max_truth even
while its stale truth_value is high. Each result carries truth_value (the
authored value, unchanged) and belief_score (what the range compared).
currency = current (default) | superseded | all selects the retirement
population, as on query_claims_by_label (is_current is its deprecated alias).
exclude_spine=true drops every claim whose properties.level is 0-2 before the
limit applies: document thesis/section/paragraph nodes (headings, keyword
lists, captions, transcript turns) and workflow thesis/phase/step nodes alike,
keeping atoms (level 3) and unleveled claims. created_after / created_before
(RFC 3339, both inclusive, applied in SQL before limit) with offset page
through EVERY claim you may read that was created in a window, newest first
with ties broken by id, so stepping offset by limit lists each row once and a
short page is the last, provided no claim is written into the window between
pages (offsets are positional; see created_before); an inverted window or a
negative offset is refused as invalid params. Returns claims with their labels
and retirement state. Details:
docs/architecture/mcp-tool-reference.md#query_claims

## link_epistemic

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included.

Create a BELIEF-AFFECTING epistemic edge between two existing claims and wire
it into Dempster-Shafer belief propagation. Direction is source -> target
('source RELATIONSHIP target').

Valid relationships: positive: supports, corroborates, elaborates,
generalizes, specializes (they transmit the source's belief toward the
target); negative: contradicts, refutes (they transmit it against the target);
cites is also accepted as a structural edge that moves no belief, and so is
qualifies (a scope caveat: the source bounds the conditions under which the
target applies; moves no belief) — use it instead of contradicts for a caveat
that limits where the target holds without saying it is false — and so is
SAME_MEANING_AS (an identity assertion: the two claims say the same thing and
both stay current; moves no belief), in that exact upper-case spelling: use it,
not corroborates, for restatements that should both stay current (its old name
EQUIVALENT_TO is refused; the evidential equivalent_to, an evidential_support
factor, goes to POST /api/v1/edges).

For a positive edge polarity is not a guarantee of direction: the edge carries
the source's whole belief interval, scaled by the relationship's factor, so
the source's doubt travels with its belief, both its disbelief (1 -
plausibility) and its open-world (frame-incompleteness) mass. So a positive
edge can LOWER the target's belief and pignistic_prob when the source is
weakly believed or frame-incomplete (open-world mass hits hardest when the
target carries open-world mass of its own); read target_belief rather than
assuming a rise.

A negative edge means mutual exclusion (source and target cannot both be
true): only the source's belief arrives, scaled by the relationship's factor,
as disbelief in the target, together with the source's open-world mass; the
source's disbelief transfers nothing. So a negative edge puts no mass on the
target being true, a weakly believed or disbelieved source barely moves its
target, and a negative edge cannot RAISE the target's belief or pignistic_prob
(beyond the renormalisation of open-world mass the target already carries,
which combining any new mass function causes).

A newly created edge also emits an edge.added event. Idempotent on (source,
target, relationship), and on the unordered pair for contradicts /
corroborates: a re-hit returns the existing
edge with was_created=false.

The edge is written even when no belief moves. belief_wired=true means THIS
call materialized the edge's mass function and recomputed the target —
including on a re-hit when the edge had none yet and its source has since
gained belief. belief_wired=false means no belief moved: the source has no
belief interval, the source's restricted mass is vacuous (e.g. a contradictor
with ~no belief), the edge was already wired, the relationship is structural,
or the wiring was refused (e.g. the target is a group-private claim owned by a
group the calling agent (your own OAuth agent over HTTP, where a caller with
no authenticated principal cannot write; this server's own agent on stdio)
cannot write). belief_wired_reason names which, and is omitted when
belief_wired is true: source_has_no_belief, vacuous_source_mass,
already_wired, structural_relationship, or refused_or_failed (a refused or
failed wiring).

Two further values are defensive and appear only when the edge or its source
changes underneath the call (a concurrent retraction or removal):
edge_retracted and source_author_unresolved. target_belief is the {belief,
plausibility, pignistic_prob} of belief_target_claim_id, which is your SOURCE
on a reverse-direction re-hit of a symmetric edge.

The target's cached belief is refolded only when binary_truth owns it (the
claim's cache-owner frame): a compound (a claim with an in-force decomposes_to
edge, whose belief derives from its parts) keeps its cache, and so does a
claim whose cache another frame owns; belief_wired is still true once the mass
function is stored, and target_belief reports the cache as stored.

A contradicts or refutes edge onto a target whose text asserts several
independent things and that has no decomposes_to children disputes all of them
at once: the edge is written and the response adds partial_contradiction_risk
{conjuncts, hint} (decompose the target and aim at the atom you dispute), or,
when the server runs EPIGRAPH_CONTRADICT_COMPOUND_GUARD=refuse, it is refused
(compound_contradiction_target) with nothing written. For supersedes use
supersede_claim instead. The edge, its belief wiring and its edge.added event
commit together on one transaction with the calling agent's write authority.

An endpoint in a group-private claim owned by a group the calling agent cannot
write is refused with nothing written. OWNERSHIP OF WHAT YOU ATTACH (migration
114): attaching to a PUBLIC claim does not require owning it.

When the claim is owned by a group the calling agent cannot write (most public
claims are owned by the shared world group), the edge's mass function is owned
by the calling agent's own group (its operator's group for an operated agent)
and stays public, and belief_wired=true once that mass function is stored and
the target's combination recomputed; the target's CACHED belief is updated
from that combination through an audited path only when the cache already
carries binary_truth or the target has no cache at all, and target_belief
always reports the cache as stored (so it may be unchanged); the target
claim's truth_value and labels are not written.

If the claim's owner later makes it non-public, rows you attached become the
claim owner's (owner and visibility follow the claim). LIMITATION: the claim's
cached belief combines every stored BBA as an independent source, so many
submissions from ONE writer weigh as many sources; the cache is attributed per
write and recomputable, and truth_value is never moved by a non-owner.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Create a BELIEF-AFFECTING epistemic edge source -> target between two existing
claims and wire it into Dempster-Shafer belief. Positive: supports,
corroborates, elaborates, generalizes, specializes. Negative (mutual
exclusion): contradicts, refutes. Moving no belief: cites, qualifies (a scope
caveat: the source bounds the conditions under which the target applies; moves
no belief), used instead of contradicts for a caveat, and SAME_MEANING_AS (an
identity assertion: the two claims say the same thing and both stay current;
moves no belief), in that exact spelling (equivalent_to, an evidential_support
factor, goes to POST /api/v1/edges). For supersedes use supersede_claim. A
positive edge carries the source's doubt too, so it can LOWER the target's
belief: read target_belief. A negative edge cannot raise it. Idempotent on
(source, target, relationship), and on the unordered pair for contradicts /
corroborates: a re-hit returns the edge with was_created=false. The edge is
written even when no belief moves: belief_wired=true means this call stored
the edge's mass function and recomputed the target, else belief_wired_reason
says why (source_has_no_belief, vacuous_source_mass, already_wired,
structural_relationship, refused_or_failed, edge_retracted,
source_author_unresolved). target_belief is belief_target_claim_id's cache as
stored. A contradicts or refutes onto an undecomposed compound adds
partial_contradiction_risk {conjuncts, hint}, or is refused
(compound_contradiction_target) under
EPIGRAPH_CONTRADICT_COMPOUND_GUARD=refuse. Edge, wiring and edge.added event
commit together as the calling agent; an endpoint in a group-private claim you
cannot write is refused, nothing written. On a PUBLIC claim you cannot write
the mass function is your group's and the target's truth_value and labels are
not written. Details: docs/architecture/mcp-tool-reference.md#link_epistemic

## submit_ds_evidence

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included.

Submit Dempster-Shafer evidence (mass function / BBA) for a claim within a
frame, optionally under a perspective_id, and recompute the claim's cached
belief when this frame is the claim's cache-owner frame. CACHE OWNER: a
claim's cached belief is the fold of ONE frame, the one recompute_beliefs and
retract_bba also refold: a frame holding an input at least as widely readable
as the claim ranks first, then binary_truth, then claim_validity, then the
frame the cache already records, then the frame of the claim's earliest input;
a compound (a claim that decomposes into others) has no owner.

COMPOUND TARGET: these masses carry no evidence text, so on a compound they
are governed by EPIGRAPH_COMPOUND_WRITE_GUARD: under warn (the default) the
BBA is stored but never folded into the compound's cached belief, and
deprecated_compound_target lists the compound's atoms you can see; under
refuse the call is refused with invalid_params (data.error = compound_target,
data.visible_atoms) and nothing is written. File it on the atoms instead.
Evidence filed on any other frame is stored and counted in bba_count, the
response's belief is that frame's own combination, the cache is left as it
was, and warnings says so.

The frame assignment, the BBA and the recomputed belief commit together; a
refusal (e.g. the claim is a group-private claim owned by a group the calling
agent (your own OAuth agent over HTTP, where a caller with no authenticated
principal cannot write; this server's own agent on stdio) cannot write, or the
caller cannot read the claim, which is reported as not found) writes nothing,
and every refusal is decided before the commit, never after the evidence is
stored.

Resubmitting for the same claim, frame and perspective_id REPLACES this
agent's earlier BBA there rather than adding to it; the response's
write_outcome says which happened (inserted, unchanged for an identical
resubmission that was not combined again, or replaced), deduplicated is true
exactly when it is unchanged, and an unchanged or replaced write adds an entry
to warnings.

The belief is recomputed by the same combine recompute_beliefs uses (a
Dempster fold over the claim's BBAs that reports the fold's aggregate conflict
as mass_on_conflict): combination_method is stored and echoed as method_used,
but neither it nor gamma changes the returned belief: both are DEPRECATED, and
sending a combination_method other than Dempster, or any gamma, adds an entry
to the response's warnings array (omitted when empty).

An evidence_type the recompute cannot resolve to a calibrated weight (not a
calibration.toml [evidence_type_weights] key or [evidence_type_aliases] alias,
nor in the frame's own evidence_type_weights override) is accepted and
combined at the 0.5 unknown-type reliability, and is returned in unknown_keys
with an explanatory entry in warnings: a warning, never a refusal. OWNERSHIP
OF WHAT YOU ATTACH (migration 114): attaching to a PUBLIC claim does not
require owning it.

When the claim is owned by a group the calling agent cannot write (most public
claims are owned by the shared world group), the BBA is owned by the calling
agent's own group (its operator's group for an operated agent) and stays
public; the claim's frame assignment stays owned by the claim's group (created
if missing, never changed: an existing hypothesis_index is kept; a missing
binary_truth assignment can be created only at hypothesis_index 0, i.e.

TRUE, and any other index is refused with nothing written) and its cached
belief is recombined over every writer's BBAs through an audited path only
when this frame owns the cache and the cache already carries it, or on
binary_truth when the claim has no cache at all (a warning says when it was
not); the claim's truth_value and labels are not written. If the claim's owner
later makes it non-public, rows you attached become the claim owner's (owner
and visibility follow the claim).

LIMITATION: the claim's cached belief combines every stored BBA as an
independent source, so many submissions from ONE writer weigh as many sources;
the cache is attributed per write and recomputable, and truth_value is never
moved by a non-owner.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Submit Dempster-Shafer evidence (mass function / BBA) for a claim within a
frame, optionally under a perspective_id. The belief is recomputed by the same
combine recompute_beliefs uses (a Dempster fold over the claim's BBAs that
reports the fold's aggregate conflict as mass_on_conflict), and the claim's
cached belief changes only when this frame is its cache-owner frame; evidence
on any other frame is stored and counted in bba_count, the response's belief
is that frame's own combination, and warnings says so. On a compound claim
EPIGRAPH_COMPOUND_WRITE_GUARD applies: warn (default) stores the BBA without
folding it and lists the visible atoms in deprecated_compound_target; refuse
answers invalid_params (data.error = compound_target, data.visible_atoms) with
nothing written. File on the atoms instead. Frame assignment, BBA and belief
commit together; every refusal (a claim you cannot read is not found; a
group-private claim whose group the calling agent cannot write) writes
nothing. Resubmitting for the same claim, frame and perspective_id REPLACES
your earlier BBA: write_outcome is inserted, unchanged (deduplicated=true, not
combined again) or replaced. combination_method and gamma are DEPRECATED and
do not change the belief (a non-Dempster method or any gamma adds a warning).
An evidence_type with no calibrated weight is combined at 0.5 and returned in
unknown_keys: a warning, never a refusal. On a PUBLIC claim you cannot write,
the BBA is your group's and public, the claim's truth_value and labels are not
written, and a missing binary_truth assignment can be created only at
hypothesis_index 0. Details:
docs/architecture/mcp-tool-reference.md#submit_ds_evidence

## mark_duplicate

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included.

Mark a claim as a duplicate of a canonical claim WITHOUT creating a new claim.
Sets supersedes+is_current=false on the duplicate; canonical's own row
untouched. It also writes a same_as identity edge duplicate -> canonical whose
properties.dedup records this tool, the rule and your reason (when given). A
mark can be undone: unmark_duplicate (or HTTP POST /api/v1/claims/:id/undedup)
reverses the dedup on a server holding the administrative (maintenance)
connection; request-serving servers refuse it with nothing written, and there
an operator runs the un-mark as the `unmark_duplicate` CLI on the maintenance
DSN. Undoing a mark therefore takes an operator: mark only what you are sure
of.

USE IT when one claim restates another and only one should stay current; the
canonical must be CURRENT (a mark onto a retired claim is refused with nothing
written). For two claims that should BOTH stay current, link them instead
(link_epistemic with SAME_MEANING_AS for a belief-neutral identity link, or
link_epistemic corroborates when one should support the other's belief); for
an operational index family (a lead list, a tracker), use plan_label_dedup /
apply_label_dedup (docs/conventions/duplicates-and-index-hygiene.md).

WHO MAY: scope claims:write, and the caller must WRITE the group that owns the
DUPLICATE (admin or writer membership; being its author is not enough), or
hold claims:admin; the caller must likewise write the group that owns the
CANONICAL (or hold claims:admin), because the cascade moves other writers'
edges and mass functions onto it; a canonical it can read but not write is
refused the same way, naming the canonical.

The act commits on one transaction stamped with the CALLER's own authority
(your own OAuth agent over HTTP, where a caller with no authenticated
principal cannot write; this server's own agent on stdio); only a claims:admin
caller on a duplicate it does not write acts with this server's agent's
authority instead, and only while its token's own client record still grants
claims:admin (a de-scoped or revoked client's token, and the injected context
of an --allow-unauthenticated-http listener, which has no client record, are
refused there with ADM02 and nothing written).

A duplicate or canonical the caller cannot read is reported as not found,
exactly like a missing one; a duplicate it can read but may not retire is
refused with data.error="not_owner", data.rule="not_claim_writer" and nothing
written.

The follow-on cascade is administrative and reported as
cascade.status="deferred" (the replay timer applies it): the duplicate's edges
move to the canonical, except the edges that record the duplicate itself,
which stay on it: an agent's authorship of it (AUTHORED or asserts from an
agent), a supersede act edge, retracted edges, lineage (supersedes, in any
case) edges, the same_as identity edge, the document ingest's own edges, and a
non-public duplicate's executes edges; an edge whose triple the canonical
already has is retracted instead of moved; the moved edges' edge-keyed mass
functions move with them; when the canonical is a PUBLIC claim the caller
cannot write (reachable with claims:admin only), the moved mass functions are
owned by their writers' groups (public) and the canonical's frame assignments
are created through an audited path (a duplicate bound to binary_truth at a
non-zero hypothesis_index cannot pass that binding to such a canonical: the
call is refused with nothing written).

Use REST endpoint POST /api/v1/claims/:id/dedup for audit-trail provenance.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Mark a claim as a duplicate of a canonical claim WITHOUT creating a new claim:
the duplicate gets supersedes and is_current=false plus a same_as identity
edge to the canonical (properties.dedup records this tool, the rule and your
reason); the canonical's row is untouched and must be CURRENT. A mark can be
undone: unmark_duplicate (or HTTP POST /api/v1/claims/:id/undedup) on a server
holding the maintenance connection; request servers refuse it, and there an
operator runs the `unmark_duplicate` CLI on the maintenance DSN. Undoing a
mark therefore takes an operator: mark only what you are sure of. For two
claims that should BOTH stay current use link_epistemic (SAME_MEANING_AS or
corroborates); for an index family use plan_label_dedup / apply_label_dedup.
WHO MAY: claims:write and WRITE access to the groups that own the duplicate
and the canonical (authorship is not enough), or claims:admin (acting with
this server's agent's authority only while the token's client record still
grants claims:admin; else ADM02, nothing written). An unreadable claim is not
found; a readable duplicate you may not retire is refused with
data.error="not_owner", data.rule="not_claim_writer". The cascade is reported
as cascade.status="deferred" (the replay timer applies it): the duplicate's
edges move to the canonical, except the edges that record the duplicate
itself, which stay on it: an agent's authorship of it, a supersede act edge,
retracted edges, lineage (supersedes, in any case) edges, the same_as identity
edge, the document ingest's own edges, and a non-public duplicate's executes
edges; an edge the canonical already has is retracted instead of moved, and
edge-keyed mass functions move with their edges. Use POST
/api/v1/claims/:id/dedup for audit-trail provenance. Details:
docs/architecture/mcp-tool-reference.md#mark_duplicate

## recall_with_context

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included.

Semantic search over every embedded claim in the graph (paragraphs, atoms,
sections, workflow steps, submit_claim / memorize claims) with batched
structural context: parent paper, parent section, child atoms (with
cross-paragraph bridges; each atom carries its authored truth_value and its
belief_score, the effective belief on the same scale as the hit's own
belief_score), sibling paragraphs, neighbor paragraphs reachable via
continues_argument / atom-bridge / atom-atom-bridge, CORROBORATES neighbors,
and epistemic-edge neighbours (epistemic_edges: supports / refutes /
contradicts / specializes / elaborates / cites, each with relationship,
direction incoming|outgoing, truth_value; capped per relationship by
epistemic_limit, default 4; epistemic_edges_total / _truncated report the full
count).

Parentage is enrichment, not eligibility: a hit with no paper attribution
omits `paper` and has `section: null`. atoms, siblings and neighbor_paragraphs
are built from the paper hierarchy, so only level-2 paragraph hits get them
filled (an atom or section hit still carries `paper`, with those lists empty);
corroborates and epistemic_edges come from the hit's own edges at any level,
with or without a paper. `paragraph_id` is the hit's claim id whatever its
level. Always searches the 1536-d embedding every write path fills:
centroid_dim=3072 is refused (that column is offline-only, written by the
re-embed CLI alone).

Set diverse=true (optional max_themes, diversity_weight) to spread results
across multiple themes via submodular selection — falls back to flat ANN (same
response shape, no indication in it) when the corpus has no themes yet, or
when fewer than half of the query's nearest claims belong to the max_themes
themes it would draw from, so a partial or stale theme set cannot crowd out
relevant unthemed results. diverse=true is rejected alongside
paper_doi_filter: the theme candidate pool cannot be restricted to one paper.
epistemic_partition=true CHANGES THE RESPONSE SHAPE:

`results` is omitted and the same hits come back grouped under
`epistemic_partition` as confirmed / uncertain / open_question.
diversity_radius (cosine distance, (0.0,2.0], try 0.15) drops any hit too
close to a better-ranked one already kept — it SHRINKS the page rather than
back-filling, and hits with no measurable distance (workflow hits, unembedded
claims, the embedder-down lexical leg) are always kept.

The grouping is post-retrieval and order-preserving — same set, same ranking
within each bucket — buckets read each hit's belief_score (the value min_truth
gates on, not the authored truth_value), and contest wins over score, so a 0.9
paragraph with a live refutation lands in open_question. The min_truth floor
runs over every retrieved candidate BEFORE the cut to limit, so a candidate
below it gives its slot to the next-ranked one that clears it (retrieved =
limit candidates by default, the over-fetched pool with rerank, the expanded
set with graph_expansion_depth).

Every response reports below_confidence_floor (how many retrieved candidates
that floor dropped, counted over all of them, not only the page) and
insufficient_confidence (true when candidates were retrieved but none cleared
the floor, as opposed to nothing relevant). group_by_parent=true reorders the
page so hits sharing a decomposes_to parent (the atoms of one compound claim)
come back adjacent at their best member's rank, each tagged parent_claim_id;
it changes order only, never the set.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Semantic search over every embedded claim (paragraphs, atoms, sections,
workflow steps, submit_claim / memorize claims) with batched structural
context: parent paper and section, child atoms (each with truth_value and
belief_score), sibling and neighbor paragraphs, CORROBORATES neighbors, and
epistemic-edge neighbours (epistemic_edges: supports / refutes / contradicts /
specializes / elaborates / cites, each with relationship, direction
incoming|outgoing, truth_value; capped per relationship by epistemic_limit,
default 4; epistemic_edges_total / _truncated give the full count). A hit with
no paper omits `paper` and has `section: null`; atoms, siblings and neighbors
are filled for level-2 paragraph hits only. centroid_dim=3072 is refused.
diverse=true (max_themes, diversity_weight) spreads results across themes,
silently falling back to flat ANN when themes are missing or cover too little;
it is rejected with paper_doi_filter. epistemic_partition=true CHANGES THE
RESPONSE SHAPE: `results` is omitted and hits are grouped as confirmed /
uncertain / open_question by belief_score, contest first, so a 0.9 paragraph
with a live refutation lands in open_question. diversity_radius (cosine, try
0.15) drops near-copies and shrinks the page. min_truth filters every
retrieved candidate before the cut to limit; below_confidence_floor counts the
dropped ones and insufficient_confidence=true means none cleared it.
group_by_parent=true puts atoms of one parent together (parent_claim_id);
order only. Details:
docs/architecture/mcp-tool-reference.md#recall_with_context

## improve_workflow_hierarchy

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included.

Create a generation-incremented hierarchical variant of an existing workflow.
Looks up parent by canonical_name, finds its latest generation, and ingests
the new extraction with generation = parent + 1 and parent_canonical_name
linked. Same-lineage improvement only: the new variant's canonical_name and
parent_canonical_name are both set to the tool's `parent_canonical_name`
param; cross-lineage variants are not supported. The new generation keeps the
lineage's visibility: a public lineage stays public (in its group when you
write it, else in your own group), a group lineage stays in its group, which
you must write.

Each call produces a new generation, so the extraction must carry at least one
step: an extraction with no steps (including steps under an unrecognised key,
which are ignored) is refused as invalid params and mints no generation; fix
the payload rather than retrying it. Same all-or-nothing behaviour as
ingest_workflow; texts unchanged from the parent are reused, not duplicated. A
new generation of a group-private lineage inherits the lineage's group (its
workflows row and every claim it creates stay in that group), and the calling
agent itself must write that group.

Over HTTP, requires authority over the parent lineage when it records a
submitter (the submitter, its operator, an agent acting for it through a live
operator link, a live writer of the lineage's owner group, or a claims:admin
token whose client record still grants it claims:admin (the audited admin
path: the write is recorded as a workflows.admin_write security event naming
the admin; claims:admin in the token alone is refused); batch H-b), and the
new generation inherits that submitter; a lineage with no recorded submitter
(created before then) admits over HTTP only a live writer of its owner group
or the audited claims:admin path to improve it, and the new generation records
no submitter either.

Over stdio (no token) this server's own agent is checked against the target
workflow: it must read the workflow on its own stamp (a workflow it cannot
read is refused without being named) and, for a group workflow, write that
group; then the recorded submitter, the submitter's operator, an agent acting
for the submitter or for the submitter's operator through a live operator
link, or a live writer of the workflow's owner group is admitted (no admin
path without a token), while a workflow with no recorded submitter is admitted
on stdio only to a live writer of its owner group (reading it is not enough);
each admitted stdio write is recorded as a workflows.caller_write security
event with transport stdio and no token.

Every generation admitted over HTTP through the submitter, operator or
owner-group writer arm is recorded as a workflows.caller_write security event
naming the arm, the acting agent, the human it acted for and the parent
lineage's workflow (the rows themselves are authored by the acting agent).
AUTHORSHIP: every claim this call creates gets one AUTHORED edge (agent ->
claim) from the acting agent (your own OAuth agent over HTTP; this server's
agent on stdio), written in the same transaction; the claims themselves are
authored by the acting agent too.

A claim the call only reuses (a step already present, an operation atom shared
with another workflow, a re-ingest) keeps its creator's edge and gets none.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Create a generation-incremented hierarchical variant of an existing workflow:
finds the latest generation of parent_canonical_name and ingests the
extraction at generation + 1 in the same lineage (canonical_name and
parent_canonical_name are both set to that param; cross-lineage variants are
not supported). The extraction must carry at least one step: one with no steps
(including steps under an unrecognised key) is refused as invalid params and
mints nothing; fix the payload rather than retrying. Same all-or-nothing
behaviour as ingest_workflow; texts unchanged from the parent are reused. The
new generation keeps the lineage's visibility: a public lineage stays public
(in its group when you write it, else your own), and a group-private lineage
stays in its group, which the calling agent must write. AUTHORITY: over HTTP
the parent lineage's recorded submitter, its operator, an agent acting for it
through a live operator link, a live writer of its owner group, or a
claims:admin token whose client record still grants it (the audited admin
path; claims:admin in the token alone is refused); a lineage with no recorded
submitter admits only a live owner-group writer or the admin path. The new
generation inherits the submitter. On stdio this server's own agent must read
the workflow (and write a group workflow's group) and hold one of the same
roles; no admin path. Admitted writes are audited. AUTHORSHIP: every claim the
call creates gets one AUTHORED edge from the acting agent (your OAuth agent
over HTTP; this server's agent on stdio); a claim it only reuses keeps its
creator's edge. Details:
docs/architecture/mcp-tool-reference.md#improve_workflow_hierarchy

## get_claim

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included.

Retrieve a single epistemic claim by its UUID, including full epistemic state,
`source_urls`: the URLs of the evidence attached to it (empty when none),
`datasets`: its dataset evidence, each {evidence_id, type: "dataset",
root_uri, manifest_uri, manifest_blob_id, manifest_hash (<algorithm>:<hex>),
hash_algorithm, file_count, total_bytes, sample_id, blob_ids} (empty when
none), and `authored_by`, tagged by `source`. `source: "agent"` (the filer is
the author: no readable creation record names a document, e.g. a claim stated
directly, or one a document later repeated): `agent` {id, display_name} that
filed it;

`human` {id, display_name}, the human the agent was bound to WHEN IT FILED the
claim (every id is always shown; every display_name in this block, the
agent's, the human's, the ingesters', named_by, added_by and the authors', is
shown only to readers that person is named to: the filer of a claim you can
read and its human are always named, an ingester or an author you are not
admitted to see reads display_name as its oauth:<client row id> placeholder,
as a nameless service principal does)

(its operator link from creation until retirement, else the client allowance
in force then; null when bound to none then, e.g. a claim filed after the link
was retired, and on a human's own claim), shown to every reader and never
inferred from an OPERATED_BY edge; `prompt_snapshot` {snapshot_id, model,
prompt_hash, started_at} it was running at the claim's created_at, shown only
to the agent's linked human and to admins (prompt text is never included).
`source: "literature"` (the document ingest recorded, when the claim was
created, that a document's ingest created it; never decided from a bare
asserts edge or from content):

`paper` {paper {id, doi, title}, authors [{id, display_name, position, role,
affiliations, pending_countersign: false}] (the claim's primary authors: the
ones the creating ingest recorded when it created the claim, each on that
ingest's own authorship of the document; a later ingest of the same document
never changes them, and another ingest's authorship never makes a recorded
author primary), pending_authors [{..., pending_countersign: true, named_by
{id, display_name}}] (named by an ingester, not yet countersigned, never
primary: a person a stranger's ingest named is pending on the stranger's claim
even when the person really authored the document), added_authors [{...,
added_by {id, display_name}}] (added to the document by a later ingest that
also recorded this claim, never primary), authors_truncated; only the ingests
that recorded this claim through the document contribute authors, each author
once}, and `ingested_by` {agent, human, prompt_snapshot} (the agent that ran
the creating ingest, under the same rules; never an author).

Both carry `corroborated_by` (every other document you can read whose ingest
recorded the claim, same shape as `paper`, at most 10, never authors of the
claim), `corroborated_by_truncated`, `ingesters` [{agent, human (bound at the
time of that ingest), paper_id, created_claim, recorded_at}] (every ingest you
can read, the creating one included) and `ingesters_truncated`. A part you may
not see is null, exactly as a part that does not exist.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Retrieve a single epistemic claim by its UUID, including full epistemic state,
`source_urls` (URLs of its evidence), `datasets` (its dataset evidence:
{evidence_id, type: "dataset", root_uri, manifest_uri, manifest_blob_id,
manifest_hash, hash_algorithm, file_count, total_bytes, sample_id, blob_ids}),
and `authored_by`, tagged by `source`. `source: "agent"` (the filer is the
author): `agent` {id, display_name}; `human` {id, display_name}, the human the
agent was bound to WHEN IT FILED the claim (null when none), never inferred
from an OPERATED_BY edge; `prompt_snapshot` {snapshot_id, model, prompt_hash,
started_at}, shown only to the agent's linked human and admins. `source:
"literature"` (the creating ingest recorded that a document created it):
`paper` {paper {id, doi, title}, authors (the primary authors the creating
ingest recorded, or an operator's replacement of one), pending_authors (named,
not yet countersigned, never primary), added_authors (added by a later ingest,
never primary), authors_truncated} and `ingested_by` {agent, human,
prompt_snapshot}. Both carry `corroborated_by` (other readable documents that
recorded the claim, at most 10), `corroborated_by_truncated`, `ingesters`
[{agent, human, paper_id, created_claim, recorded_at}] and
`ingesters_truncated`. Every id is shown; a display_name only to readers that
person is named to (else its oauth:<client row id> placeholder). A part you
may not see is null, exactly as a part that does not exist.
workflow_attribution names are never authors. Details:
docs/architecture/mcp-tool-reference.md#get_claim

## evolve_step

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included.

Evolve a versioned step or operation by atomically creating a new claim that
supersedes or revises an existing one. Use 'supersedes' for linear refinement;
'revises' for a concurrent branch from a common ancestor. The new claim shares
the same step_lineage_id as the parent. With 'supersedes' the new claim
records supersedes = parent and the administrative Supersede cascade (as
supersede_claim runs it) carries the retired step's edges onto it; the
response's `cascade` reports it (status applied; deferred, for the replay
timer to apply, when this server has no maintenance connection; or failed, and
replayable), with `belief_cascade`.

The workflow's `executes` edge, its step chain (`step_follows` /
`phase_follows`), the lineage's `revises` history and other agents' `asserts`
/ `AUTHORED` stay on the retired step. 'revises' retires nothing and runs no
cascade.

Authority: when any workflow executes the parent's step lineage (the parent or
any claim sharing its step_lineage_id, retracted `executes` edges included),
over HTTP the caller needs workflow authority over EVERY such workflow, as
add_step and delete_step need over theirs: its recorded submitter, the
submitter's operator, an agent acting for the submitter or for the submitter's
operator through a live operator link, a live writer of its owner group, or a
claims:admin token whose client record still grants it claims:admin (the
audited admin path, recorded as a workflows.admin_write security event); a
workflow with no recorded submitter admits a live writer of its owner group or
the audited admin path.

Anyone else is refused with nothing written, and the refusal names the
workflow and its submitter, except that a refusal over a workflow you cannot
read never names it: it is answered exactly as for a parent step that does not
exist. Each admitted write is recorded as one workflows.caller_write (or
workflows.admin_write) security event per workflow. A claim no workflow
executes is unaffected.

Over stdio (no token) this server's own agent is checked against the target
workflow: it must read the workflow on its own stamp (a workflow it cannot
read is refused without being named) and, for a group workflow, write that
group; then the recorded submitter, the submitter's operator, an agent acting
for the submitter or for the submitter's operator through a live operator
link, or a live writer of the workflow's owner group is admitted (no admin
path without a token), while a workflow with no recorded submitter is admitted
on stdio only to a live writer of its owner group (reading it is not enough);
each admitted stdio write is recorded as a workflows.caller_write security
event with transport stdio and no token.

Every workflow that executes the lineage is checked, including one whose
`executes` edge, lineage member or row you cannot see (a group plan reusing a
public step, a lineage whose members were split across tenancies): the server
finds it without your row security, applies the same rules to it, and answers
any refusal over it exactly as for a parent step that does not exist, never
naming it.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Evolve a versioned step or operation by atomically creating a new claim that
supersedes or revises an existing one, sharing its step_lineage_id. Use
'supersedes' for linear refinement: the new claim records supersedes = parent
and the administrative Supersede cascade (as supersede_claim runs it) carries
the retired step's edges onto it; the response's `cascade` reports it
(applied; deferred, for the replay timer, when this server has no maintenance
connection; or failed, and replayable), with `belief_cascade`. The workflow's
`executes` edge, its step chain (`step_follows` / `phase_follows`), the
lineage's `revises` history and other agents' `asserts` / `AUTHORED` stay on
the retired step. Use 'revises' for a concurrent branch: 'revises' retires
nothing and runs no cascade. AUTHORITY: when workflows execute the parent's
step lineage (retracted `executes` edges included), the caller needs workflow
authority over EVERY one, as add_step does: over HTTP its recorded submitter,
the submitter's operator or an agent acting for either through a live operator
link, a live writer of its owner group, or the audited claims:admin path (no
recorded submitter: only an owner-group writer or the admin path); on stdio
this server's own agent must read the workflow (and write a group workflow's
group) and hold one of the same roles. Anyone else is refused with nothing
written. Every workflow that executes the lineage is checked, including one
whose `executes` edge, lineage member or row you cannot see, and a refusal
over such a workflow is answered exactly as for a parent step that does not
exist, never naming it. Admitted writes are audited per workflow. Details:
docs/architecture/mcp-tool-reference.md#evolve_step

## store_workflow

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included.

Store a new workflow with ordered steps and prerequisites. Returns a
workflow_id from the hierarchical `workflows` table — NOT a claim id, so
`get_claim` on it 404s. Retrieve it with `find_workflow` (which searches both
stores) or `find_workflow_hierarchical`. Use `report_workflow_outcome` with
the returned id to record execution results. All-or-nothing: on any error
nothing is written. The steps are filed under a phase titled 'Body'; its rows
(and the step rows) are scoped to this workflow, so phase and step texts
shared with other workflows do not conflict.

VISIBILITY: by default the new workflow is PRIVATE to its owner group (your
one team group if you write exactly one, else your own default group); pass
tenancy={"visibility":"public","owner_group_id":G} to publish it, owned by a
group G you write, or tenancy={"visibility":"group","owner_group_id":G} to
keep it private to G. A re-store of an existing goal writes nothing, not even
the goal embedding.

The workflow records its submitter, the calling agent (your own OAuth agent
over HTTP, where a caller with no authenticated principal cannot write; this
server's own agent on stdio), and over HTTP only that submitter, its operator,
an agent acting for it through a live operator link, a live writer of the
workflow's owner group, or a claims:admin token whose client record still
grants it claims:admin (the audited admin path: the write is recorded as a
workflows.admin_write security event naming the admin; claims:admin in the
token alone is refused) may later add or delete its steps or add a generation;
a re-ingest never changes the recorded submitter, and a re-ingest of a
workflow you cannot read (a group plan outside your groups) returns no
workflow_id.

Every write admitted over HTTP through the submitter, operator or owner-group
writer arm is recorded as a workflows.caller_write security event naming the
arm, the acting agent, the human it acted for, the submitter, the tool, the
workflow and the token (the rows themselves are authored by the acting agent).
A NEW generation of a canonical_name that already has rows is a generation of
that lineage whether or not parent_canonical_name is set: over HTTP it needs
the same authority over the lineage's latest generation and inherits its
submitter, and a parent_canonical_name is checked against exactly the parent
row it links (generation - 1).

A lineage with no recorded submitter (created before batch H-b) admits over
HTTP only a live writer of its owner group or the audited claims:admin path to
add a generation to it or link a variant to it as parent, and the new row
records no submitter either. A refusal writes nothing. AUTHORSHIP: every claim
this call creates gets one AUTHORED edge (agent -> claim) from the acting
agent (your own OAuth agent over HTTP; this server's agent on stdio), written
in the same transaction; the claims themselves are authored by the acting
agent too. A claim the call only reuses (a step already present, an operation
atom shared with another workflow, a re-ingest) keeps its creator's edge and
gets none.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Store a new workflow with ordered steps and prerequisites. Returns a
workflow_id from the hierarchical `workflows` table, NOT a claim id
(`get_claim` on it 404s): retrieve it with `find_workflow` or
`find_workflow_hierarchical`, and record runs with `report_workflow_outcome`.
All-or-nothing: on any error nothing is written. The steps are filed under a
phase titled 'Body', scoped to this workflow. VISIBILITY: by default PRIVATE
to its owner group (your one team group if you write exactly one, else your
default group); tenancy={"visibility":"public","owner_group_id":G} publishes
it, owned by a group G you write, and
tenancy={"visibility":"group","owner_group_id":G} keeps it private to G. A
re-store of an existing goal writes nothing, and a re-store of a workflow you
cannot read returns no workflow_id. The calling agent is recorded as submitter
(never changed by a re-ingest); over HTTP only that submitter, its operator,
an agent acting for it through a live operator link, a live writer of the
owner group, or the audited claims:admin path may later change it or add a
generation. A NEW generation of an existing canonical_name needs that
authority over the lineage's latest generation and inherits its submitter (a
lineage with no recorded submitter: only an owner-group writer or the admin
path), and parent_canonical_name is checked against the parent row it links. A
refusal writes nothing; admitted writes are audited. AUTHORSHIP: every claim
the call creates gets one AUTHORED edge from the acting agent; a claim it only
reuses keeps its creator's edge. Details:
docs/architecture/mcp-tool-reference.md#store_workflow

## update_with_evidence

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included.

Add new evidence to an existing claim and run a Dempster-Shafer belief update.
Returns before/after truth, pignistic_before (cached BetP before the call) and
mass_function_id: this call's BBA, for retract_bba (which never restores
truth_value). The call is ATOMIC: the evidence row, its BBA, the truth_value
update and any label merge commit together in one transaction or not at all.
If the belief update fails, the call returns an error naming the failing step
(e.g. `assign_claim: ...`) and writes nothing, so re-submitting the identical
evidence_data once the cause is fixed is safe and is the recovery.

OWNERSHIP OF WHAT YOU ATTACH (migration 114): attaching to a PUBLIC claim does
not require owning it.

When the claim is owned by a group the calling agent (your own OAuth agent
over HTTP, where a caller with no authenticated principal cannot write; this
server's own agent on stdio) cannot write (most public claims are owned by the
shared world group), the evidence row and its BBA are owned by the calling
agent's own group (its operator's group for an operated agent) and stay
public; the claim's cached Dempster-Shafer belief (belief / plausibility /
pignistic_prob) is recombined over every writer's BBAs through an audited path
when the cache already carries binary_truth or the claim has no cache at all
(otherwise cache_written=false, the response's belief values are this call's
combination, and warning says so); but the claim ROW stays its owner's:
truth_value is not written (truth_written=false, truth_after=truth_before,
evidence_owner="writer") and a call that carries labels is refused with
nothing written.

On a claim you can write, evidence_owner="claim_owner", truth_written=true and
cache_written=true, as before.

LABELS take update_labels' ownership rule even on a claim you can write: over
HTTP (authenticated) a call that carries labels requires ownership of the
claim (you authored it, you are its author's operator, you act for its author
or its author's operator through a live delegated run token, or your token
carries claims:admin), so a writer of the owning group who did not author the
claim is refused with nothing written; on stdio only the 'resolved' label is
gated (you must be the author or an agent linked to the same operator as its
author; a server with no declared signer identity may retire only claims it
authored) and every other label is ungated.

A group-private claim you cannot read is reported as not found; one you can
read but not write is refused. If the claim's owner later makes it non-public,
rows you attached become the claim owner's (owner and visibility follow the
claim). LIMITATION: the claim's cached belief combines every stored BBA as an
independent source, so many submissions from ONE writer weigh as many sources;
the cache is attributed per write and recomputable, and truth_value is never
moved by a non-owner.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Add new evidence to an existing claim and run a Dempster-Shafer belief update.
Returns before/after truth, pignistic_before (cached BetP before the call) and
mass_function_id: this call's BBA, for retract_bba (which never restores
truth_value). ATOMIC: the evidence row, its BBA, the truth_value update and
any label merge commit together or not at all; a failed belief update returns
an error naming the step (e.g. `assign_claim: ...`) and writes nothing, so
re-submitting the same evidence_data once the cause is fixed is safe. On a
claim you can write, evidence_owner="claim_owner", truth_written=true and
cache_written=true. On a PUBLIC claim the calling agent cannot write, the
evidence and BBA are your group's and public, the cached belief is recombined
over every writer's BBAs through an audited path when the cache carries
binary_truth or there is none (else cache_written=false and a warning),
truth_value is not written (truth_written=false, evidence_owner="writer"), and
a call with labels is refused with nothing written. LABELS take update_labels'
ownership rule even on a claim you can write: over HTTP a call with labels
requires that you authored the claim, operate or act for its author, or hold
claims:admin, so a writer of the owning group who did not author the claim is
refused with nothing written; on stdio only the 'resolved' label is gated
(author or same operator; a server with no declared signer identity may retire
only claims it authored). A group-private claim you cannot read is not found;
one you can read but not write is refused. Details:
docs/architecture/mcp-tool-reference.md#update_with_evidence

## consolidate_claims

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included.

Consolidate 2..=20 claims in one of three explicit modes. mode=identity: the
sources restate one of them, named by survivor_claim_id; every other source is
marked a duplicate of the survivor exactly as mark_duplicate does (same_as
identity edge, belief inputs pooled onto the survivor, edges moved by the
dedup cascade), and each can be un-marked with unmark_duplicate. No claim is
written and merged_content and confidence are refused. Every source's state
and your authority over every pair are checked before any source is marked.
mode=merge (rewrite is accepted as merge): the sources are complementary, not
duplicates;

ONE caller-synthesized claim is written, each source is retired with a
forwarding pointer to it, lineage is recorded as supersedes edges plus
properties.merge, and the sources' live edges are migrated onto it
(cross-source duplicates retracted so Dempster-Shafer mass is not
double-counted) by the server's administrative cascade on its maintenance
connection, audited; the result's `cascade` says applied, deferred (no
maintenance connection: the merge committed and the edge migration is recorded
for replay) or failed. A merge carries no belief inputs over and has no
un-mark. mode=abstract:

ONE caller-synthesized, more general claim is written and linked to each
source by a generalizes edge that moves no belief (it is marked
moves_belief=false, so the abstraction's confidence is not fed back into its
own sources); no source is retired and no edge moves. For merge and abstract
the caller supplies merged_content; the server never calls an LLM. Every mode
is ALL-OR-NOTHING: on any error no new claim is written, no source is retired
and no source is marked (identity marks every source in one transaction, so a
source another writer changes mid-call refuses the whole call and the error
says no source was marked), so retrying a failed call is safe.

The new claim is authored by the calling agent (your own OAuth agent over
HTTP, where a caller with no authenticated principal cannot write; this
server's own agent on stdio). A source owned by a group the calling agent
cannot write, or sources spanning two owner groups, is refused permanently
(sometimes as INTERNAL_ERROR); do not retry it. After a merge or an identity
call the retired sources are no longer current, so repeating the call fails
with 'source ... is not current', which means the first call landed. If this
agent already holds a claim with identical merged_content, that claim is
returned with already_existed=true and nothing changes.

When one existing claim already says it all, use mode=identity
(docs/conventions/duplicates-and-index-hygiene.md).

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Consolidate 2..=20 claims in one of three explicit modes. mode=identity: the
sources restate survivor_claim_id; every other source is marked its duplicate
exactly as mark_duplicate does (same_as edge, belief inputs pooled, edges
moved by the dedup cascade) and can be un-marked with unmark_duplicate; no
claim is written, and merged_content and confidence are refused. mode=merge
(rewrite is accepted as merge): ONE caller-synthesized claim is written, each
source is retired with a forwarding pointer and supersedes lineage
(properties.merge), and the sources' live edges move onto it through the
audited administrative cascade; `cascade` says applied, deferred (recorded for
replay) or failed. A merge carries no belief inputs over and has no un-mark.
mode=abstract: ONE more general claim is written and linked to each source by
a generalizes edge with moves_belief=false; nothing is retired or moved. merge
and abstract need merged_content; the server never calls an LLM. Every mode is
ALL-OR-NOTHING: on any error nothing is written, retired or marked, so a retry
is safe. The new claim is authored by the calling agent. A source owned by a
group you cannot write, or sources spanning two owner groups, is refused
permanently (sometimes as INTERNAL_ERROR); do not retry it. After a merge or
identity call, a repeat fails with 'source ... is not current', which means
the first call landed. An identical merged_content you already hold is
returned with already_existed=true. Details:
docs/architecture/mcp-tool-reference.md#consolidate_claims

## recall

The served description and each parameter's own schema text carry the
contract. This section covers the two opt-in ranking and reporting parameters
(backlogs 86516894 and bd1ab376).

**recency_weight and half_life_days.** `recency_weight` (w, in [0, 1],
default 0) and `half_life_days` (h, above 0, default 365) multiply each
candidate's fused score by `(1 - w) + w * 0.5^(age_days / h)`. The age is
measured from `created_at`, never `updated_at`, because a belief recompute
rewrites `updated_at` across the corpus.

- *When it runs.* The decay is applied after the RRF fusion (and after the
  workflows merge when `include_workflows` is set), then the list is stably
  re-sorted. The `shifted_to` succession derank and the cut to `limit` run
  after it, so succession still wins over recency.
- *The candidate window.* The SQL page is normally cut to `limit` in SQL. A
  positive weight therefore fetches a window of at least 50 candidates (the
  hybrid candidate pool) on both the hybrid and the embedder-down lexical
  branch, and the theme leg and its fusion take the same window. That is
  what lets a newer claim ranked below the page enter it; a re-sort of the
  page alone could not.
- *What does not change.* `rrf_score` is reported undecayed, so on a weighted
  page the order is not the `rrf_score` order. `paging.sql_page_len` is capped
  at `limit`, and the `auto` route's sparse test reads only the first `limit`
  rows.
- *Refusals.* A positive weight is refused beside `offset > 0`: a re-ranked
  window has no page continuity. For the same reason a theme-scoped weighted
  recall reports `paging.more_available: false`; walk a theme with
  `recency_weight` 0. Out-of-range values are refused, not clamped.
- *Zero weight.* `w = 0` fetches and orders exactly as without the
  parameter.
- *Echo and audit.* The response carries `recency {recency_weight,
  half_life_days}` only when either parameter was passed. The audit row
  always records both values.

**retention_diagnostics.** With `true`, the response carries
`retention_diagnostics {n_evicted_relevant, estimated_retention_ceiling,
top_evicted_ids, saturated}`, outside `results`.

- *What counts as relevant.* A retired claim has no embedding
  (`chk_deprecated_no_embedding`, migrations 052 and 144), so relevance comes
  from the two legs `include_superseded` reads:
  - lineage: the retired predecessors of the page's claims, up to five hops,
    so the successor's embedding stands in for the retired row's;
  - lexical: retired claims whose own text matches the query within the
    page's `tags` / `agent_id` / `since` / theme scope.
- *Visibility.* Both legs apply the caller's visibility predicate to every
  returned row, so a claim the caller cannot read is neither counted nor
  named.
- *The fields.*
  - `n_evicted_relevant` is the distinct claims the two legs reach.
  - `top_evicted_ids` is the first five of them, in `historical` order.
  - `estimated_retention_ceiling` is `current / (current + evicted)`, where
    `current` is `n_total_candidates` (the page's claims on a path with no
    candidate pool), and 1.0 when both are zero.
- *A lower bound.* The lexical leg reads at most 200 rows and the lineage
  leg is seeded from the page only, so `n_evicted_relevant` is a lower bound.
- *saturated.* True when either side of the ceiling hit a cap, so neither
  number is exact:
  - a historical leg returned as many rows as it fetches;
  - the hybrid pool was saturated (`candidate_pool_saturated`), so `current`
    undercounts;
  - on a path with no candidate pool, the page was full (`sql_page_len` equals
    `limit`) or `offset` was positive, so the page's claims undercount
    `current`.
- *Effect on the rest of the response.* `results` and `historical` are
  unchanged by the flag. The audit row records the flag and the ids it
  disclosed.

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included.

Recall relevant memories using semantic search with epistemic quality scoring.
Optional theme_id / theme_label (from list_themes) PINS the candidate pool to
one theme's members in SQL — on the hybrid dense leg, the hybrid lexical leg,
and the embedder-down lexical fallback alike — before each leg's LIMIT, and
echoes the resolved theme back as theme_scope. Unlike recall_with_context's
diverse=true, which picks themes internally by centroid similarity and exposes
neither the choice nor a way to override it.

With offset, walks one theme to exhaustion: the response's
paging.more_available (derived from the SQL page size, not the post-filtered
results) is the stop condition, because min_truth / exclude_contested run
after the page and can empty it while pages remain. theme_id/theme_label and
offset are both rejected alongside include_workflows=true — workflows carry no
theme_id and have no page-consistent counterpart. epistemic_partition=true
CHANGES THE RESPONSE SHAPE:

`results` is omitted and the same hits come back grouped under
`epistemic_partition` as confirmed / uncertain / open_question.
diversity_radius (cosine distance, (0.0,2.0], try 0.15) drops any hit too
close to a better-ranked one already kept — it SHRINKS the page rather than
back-filling, and hits with no measurable distance (workflow hits, unembedded
claims, the embedder-down lexical leg) are always kept. The grouping is
post-retrieval and order-preserving — same set, same ranking within each
bucket — buckets read each hit's belief_score (the value min_truth gates on,
not the authored truth_value), and contest wins over score, so a 0.9 claim
with a live refutation lands in open_question.

Candidate coverage: n_total_candidates counts the well-matched candidates in
the hybrid pool before limit/offset (every lexical match plus every dense
candidate with similarity >= 0.40), coverage_rate is the share of them this
response returns (0.0-1.0; 1.0 when there are none), and
candidate_pool_saturated=true means the true total may be higher (a leg hit
its 50-row cap, or the dense leg's exact retry timed out and the count comes
from its possibly short first pass). Lexical matches count regardless of the
similarity floor, so a common term can fill the lexical leg.

A low coverage_rate means well-matched candidates were left out: by the
limit/offset window (raise limit or page on with offset) or by min_truth /
exclude_contested / diversity_radius dropping rows (raising limit does not
bring those back). The three fields are absent on the embedder-down lexical
fallback. See docs/architecture/mcp-tool-overlaps.md.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Recall relevant memories using semantic search with epistemic quality scoring.
theme_id / theme_label (from list_themes) PINS the candidate pool to one theme
in SQL on every leg and echoes it as theme_scope; with offset it walks the
theme until paging.more_available is false (min_truth / exclude_contested
filter after the page, so a page can be empty while pages remain). Both are
rejected with include_workflows=true. epistemic_partition=true CHANGES THE
RESPONSE SHAPE: `results` is omitted and hits are grouped as confirmed /
uncertain / open_question by belief_score (the value min_truth gates on),
contest first, so a 0.9 claim with a live refutation lands in open_question.
diversity_radius (cosine, try 0.15) drops near-copies of better-ranked hits
and shrinks the page. n_total_candidates counts well-matched candidates before
limit/offset, coverage_rate is the share returned, and
candidate_pool_saturated=true means the true total may be higher (absent on
the embedder-down lexical fallback). `results` holds current claims only, on
every leg (the lexical fallback included); retired claims carry no embedding,
and include_superseded=true adds `historical`, up to 10 retired claims you may
read, found by lineage or lexical match. See
docs/architecture/mcp-tool-overlaps.md. Opt-in recency_weight and
retention_diagnostics. Details: docs/architecture/mcp-tool-reference.md#recall

## link_hierarchical

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included.

Create a cross-tier structural edge between two existing claims
(decomposes_to, section_follows, or continues_argument), or a workflow
reference: executes (workflow -> step claim; repairs a dropped executes edge),
invokes (workflow or step claim -> workflow, a sub-workflow reference;
optional at_step), depends_on (workflow -> workflow, a prerequisite) or
related_to (workflow <-> workflow, a loose symmetric see-also: one edge per
unordered pair), or an agent attribution: asserts (agent -> claim: restores a
claim's attribution to its asserting agent; only that agent itself or the
human operating it through a live binding may write it, as over the HTTP edges
route).

Endpoints are claims unless source_type / target_type (validated against the
entity_types registry) say "workflow" (or "agent", the source of asserts).
executes, invokes and depends_on refuse an edge that would close a cycle;
executes writes from the head generation only, to a claim of the plan's own
lineage or a workflow step (plan level 2) that the caller or the workflow's
submitter wrote; invokes, depends_on and related_to refuse a non-public
workflow endpoint (such an edge would be stored public).

A workflow source needs authority over that workflow, as add_step does (its
submitter, the submitter's operator or delegate, or a writer of its owner
group), and a step-claim source of invokes needs it over every workflow
executing that step; otherwise it is refused with nothing written. A reference
between public workflows is world-owned (owned_by_caller=false), so its writer
cannot patch or retract it. None of these move belief. Purpose-built for
per-chapter ingest wire-ups (chapter thesis -> book thesis, chapter[N] ->
chapter[N+1]) and workflow cross-references.

Idempotent on (source, target, relationship), and for related_to on the
unordered pair: re-runs (and a related_to in the reverse order) return the
existing edge_id with created=false. find_workflow and
find_workflow_hierarchical list each workflow's references. Bypasses HTTP and
goes straight through the repo layer.

All-or-nothing, on one transaction with the calling agent (your own OAuth
agent over HTTP, where a caller with no authenticated principal cannot write;
this server's own agent on stdio)'s write authority: an edge touching a
group-private claim you cannot read is reported as not found, and one touching
a group-private claim owned by a group the calling agent cannot write (another
agent's private claim) is refused with nothing written.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Create a cross-tier structural edge between two existing claims
(decomposes_to, section_follows, or continues_argument), a workflow reference
(executes: workflow -> step claim, repairing a dropped executes edge; invokes:
workflow or step -> workflow, optional at_step; depends_on: workflow ->
workflow prerequisite; related_to: symmetric see-also, one edge per unordered
pair), or asserts (agent -> claim: restores a claim's attribution; only that
agent or the human operating it through a live binding may write it).
Endpoints are claims unless source_type / target_type say "workflow" (or
"agent" for asserts). executes, invokes and depends_on refuse a cycle;
executes writes from the head generation only, to a claim of the plan's
lineage or a step the caller or the submitter wrote. A reference touching a
group-private workflow takes that group's tenancy, so you must write that
group. A workflow source needs workflow authority as add_step does (a step
source of invokes: over every workflow executing it). Between public ends it
is its source end's group's; you must write that group. None of these move
belief. Idempotent on (source, target, relationship), and for related_to on
the unordered pair: a re-run returns the edge_id with created=false.
All-or-nothing as the calling agent: an edge touching a group-private claim
you cannot read is not found, and one whose group you cannot write is refused
with nothing written. Details:
docs/architecture/mcp-tool-reference.md#link_hierarchical

## get_workflow_plan

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included.

Read the FROZEN plan of one hierarchical workflow generation by its
workflows-table id, as the caller.

Returns the row (canonical_name, generation, goal, parent_id, truth_value,
retired (deprecate_workflow retired the row), submitter) and every executes
target of THIS generation at every level, in the order its edge's plan_index
gives: plan_index, level, claim_id, content, phase, content_hash (hex),
content_hash_ok (seed-aware: the stored hash must match the content under this
workflow's name, or the plain hash on rows without the scope marker),
visibility, owner_group_id, truth_value, is_current and heads_diverged (an
evolve_step happened; the frozen step is still what this generation executes).

Integrity counts: hidden_count (edges you can see whose target you cannot
read: a count, never ids), unindexed_edges (no integer plan_index or level,
e.g. a step add_step did not index; not items), plan_index_gaps,
duplicate_plan_indices and retracted_edges (not items). digest_echo is the
wfd1 digest of the items, present only when every count is zero; it is
informational, because plan_index is a mutable edge property and the order is
reported as stored, never repaired, and it does not prove the plan is complete
(items missing from the END of the plan raise no count; only a comparison with
a digest pinned outside the server detects them). chain_order lists the plan's
level-2 step ids in step_follows chain order: the order find_workflow and
find_workflow_hierarchical list them in and the step_index of
report_workflow_outcome / report_hierarchical_outcome counts, so
chain_order[i] is step i there.

It is outside the digest: not digested, not attested, and items stay in
plan_index order whatever it says. It differs from the items' step order when
add_step inserted a step (unindexed: listed at its slot, not an item), or when
a writer rewrote a plan_index or a step_follows edge (every count can still be
zero); a retracted executes edge (delete_step retires one) is neither an item
nor listed. When the plan's step_follows pairs fork or cycle there is no
single chain and it falls back to stored plan_index order, an unindexed step
last; a step you cannot read splits the chain; and it is not cut at a hidden
item the way the outcome reports' step_index resolution is.

Not found when no such workflow exists or when you can see none of its
executes edges (e.g. a plan whose items are all private to a group you are not
in; a mixed public/private plan reads with gaps).

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Read the FROZEN plan of one hierarchical workflow generation by its
workflows-table id, as the caller. Returns the row (canonical_name,
generation, goal, parent_id, truth_value, retired, submitter) and every
executes target of THIS generation in plan_index order: plan_index, level,
claim_id, content, phase, content_hash, content_hash_ok, visibility,
owner_group_id, truth_value, is_current and heads_diverged (an evolve_step
happened). Integrity counts: hidden_count (targets you cannot read),
unindexed_edges, plan_index_gaps, duplicate_plan_indices and retracted_edges.
digest_echo (wfd1) is present only when every count is zero; it is
informational and does not prove the plan complete. chain_order lists the
plan's level-2 step ids in step_follows chain order: the order find_workflow
lists them in and the outcome reports' step_index counts, so chain_order[i] is
step i there. It is outside the digest: not digested, not attested, and items
stay in plan_index order. It differs from the items when add_step inserted a
step (unindexed: listed at its slot, not an item) or a writer rewrote a
plan_index or step_follows edge. When the step_follows pairs fork or cycle it
falls back to stored plan_index order; a step you cannot read splits the
chain; and it is not cut at a hidden item. Not found when no such workflow
exists or you can see none of its executes edges. Details:
docs/architecture/mcp-tool-reference.md#get_workflow_plan

## verify_claim

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included.

Verify a claim's Ed25519 signature and BLAKE3 content hash. Reports whether
the claim has been tampered with. The signature is checked against the key of
the claim's SIGNER (the agent recorded as claims.signer_id), not its author: a
claim written through MCP is authored by the calling agent and signed by the
MCP server, so it verifies (signed=true, signature_valid=true) whoever
authored it. A claim with no stored signature reports signed=false.

The signature is also checked against the attested agent_keys rows (signing,
identity-legacy) of the claim's signer and author, because a server running
with a separate signing key records its IDENTITY key as agents.public_key and
signs with a registered signing key. Only a key ADMITTED when the claim was
created verifies: an attested key whose status and validity window admit
created_at, or the signer's agents.public_key only when no agent_keys row
carries those bytes and the signer's key_kind is ed25519, so a revoked,
pending or out-of-window key verifies nothing (signature_valid=false).

A key derived from a public seed (agents.key_kind seed-derived, such as an
ingested author's name key) verifies nothing either, neither as the bare key
nor through its identity-legacy row, and neither does a derived key as the
bare key: such a claim reports signed=true, signature_valid=false, which is a
refused key, not tampering. key_bound says whether the verifying key is an
attested key of the claim's AUTHOR that was valid when the claim was created;
key_kind names it (signing, identity-legacy, or unattested when only the
signer's agents.public_key verifies; null when nothing verifies).
signature_scheme names the signed message: v1 (the digest tagged as a claim,
so an evidence or edge signature over the same digest never verifies here) or
legacy (the bare digest, written before v1; it binds no entity type); null
when nothing verifies.

A claim authored by an HTTP caller and signed by the server reports
key_bound=false: the key is the server's, not the author's. An identity-legacy
key is derived from public inputs, so a signature under it is forgeable even
when bound. key_bound covers only blake3(content): the signature names no
author or date, and created_at is writer-set, so a direct database write can
copy a bound signature onto another row with the same content.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Verify a claim's Ed25519 signature and BLAKE3 content hash: reports whether
the claim has been tampered with. The signature is checked against the claim's
SIGNER (claims.signer_id), not its author, so a claim written through MCP and
signed by the server verifies (signed=true, signature_valid=true) whoever
authored it; no stored signature reports signed=false. Only a key ADMITTED
when the claim was created verifies: an attested agent_keys row (signing,
identity-legacy) of the signer or author whose status and window admit
created_at, or the signer's agents.public_key when no agent_keys row carries
it and its key_kind is ed25519. A revoked, pending, out-of-window or
seed-derived key verifies nothing (signed=true, signature_valid=false: a
refused key, not tampering). key_bound says whether the verifying key is an
attested key of the claim's AUTHOR valid at creation; key_kind names it
(signing, identity-legacy, unattested; null when nothing verifies).
signature_scheme is v1 (the digest tagged as a claim) or legacy (the bare
digest); null when nothing verifies. A claim authored over HTTP and signed by
the server reports key_bound=false. An identity-legacy key is derived from
public inputs, so a signature under it is forgeable even when bound. key_bound
covers only blake3(content): the signature names no author or date, so a
direct database write can copy a bound signature onto another row with the
same content. Details: docs/architecture/mcp-tool-reference.md#verify_claim

## submit_claim

Submits one claim with its evidence.

**Novelty gate.** A novelty-gate hit corroborates the existing claim (an
evidence row, its BBA and an AUTHORED edge), or inserts the caller's own
claim when it may not attach; the outcomes and the MCP-only transport rule
are on the module doc of `crates/epigraph-mcp/src/tools/novelty_gate.rs`.
The pre-trim text below says such a hit writes nothing, which is stale.

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included.

Submit an epistemic claim with evidence. The full evidence text is preserved
for human audit. Supports all evidence types; the type describes the evidence
and does not weight the belief: confidence is wired once as an agent
assessment (0.6x). Prefer this over memorize when you have a source or data to
cite. The claim is authored by the calling agent (your own OAuth agent over
HTTP, where a caller with no authenticated principal cannot write; this
server's own agent on stdio) and owned by that agent's personal group, or by
its operator's personal group when the agent is operator-linked: if an
operator has revoked that personal-group membership, the call is refused and
writes nothing.

The same refusal applies over HTTP to a caller whose agent has NO live
writable membership at all (e.g. a legacy OAuth client never provisioned a
personal group); before batch H-b such a write landed as this server's agent
instead. It never restores or creates the membership; that is an operator
action. All-or-nothing: the claim, its evidence, reasoning trace, verb-edges
and its Dempster-Shafer belief (BBA, frame assignment, cached belief and
derived truth_value) commit together; if the belief cannot be wired the call
fails and nothing is written, so a retry is safe. Only the embedding is
best-effort after commit (embedded=false).

If the claim already existed the response carries a deduplicated block {by:
'content_hash' | 'novelty_gate', existing_claim_id, inputs_applied,
inputs_discarded}; it is absent on a fresh insert. content_hash (this agent
already stored byte-identical content): labels are merged and a new evidence
row and reasoning trace are recorded, but the existing belief and truth_value
do not change. novelty_gate (a near-identical current claim exists, possibly
another agent's): nothing from this call is written.

A response may carry atomicity {sentences, clause_joins, quantities,
conjunct_count, note} when the text appears to assert several independent
things (see screen_claim_atomicity); it is a warning only, the claim is
written as submitted.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Submit an epistemic claim with evidence. The full evidence text is preserved
for human audit. Supports all evidence types; the type describes the evidence
and does not weight the belief: confidence is wired once as an agent
assessment (0.6x). Prefer this over memorize when you have a source or data to
cite. The claim is authored by the calling agent (your own OAuth agent over
HTTP, where a caller with no authenticated principal cannot write; this
server's own agent on stdio) and owned by its personal group, or its
operator's when operator-linked. A call is refused with nothing written when
that personal-group membership was revoked or (HTTP) the agent has no live
writable membership at all; restoring it is an operator action.
All-or-nothing: the claim, its evidence, reasoning trace, verb-edges and its
Dempster-Shafer belief commit together; if the belief cannot be wired nothing
is written, so a retry is safe. Only the embedding is best-effort after commit
(embedded=false). When the claim already existed the response carries
deduplicated {by: 'content_hash' | 'novelty_gate', existing_claim_id,
inputs_applied, inputs_discarded}. content_hash (you already stored identical
content): labels merge and a new evidence row and trace are recorded; belief
and truth_value do not change. novelty_gate (a near-identical current claim,
possibly another agent's): no claim row is written and your evidence
corroborates it (corroboration {claim_id, evidence_id}: an evidence row, its
BBA and an AUTHORED edge), or, when you may not attach to it, your own claim
is inserted (corroboration.refused). If the gate could not run, gate_skipped
{reason} says so. HTTP POST /api/v1/claims runs no novelty gate. A response
may carry atomicity {sentences, clause_joins, quantities, conjunct_count,
note} when the text asserts several things (see screen_claim_atomicity); a
warning only. Details: docs/architecture/mcp-tool-reference.md#submit_claim

## memorize

Quick-stores a memory as a testimonial claim.

**Novelty gate.** A novelty-gate hit corroborates the existing claim (an
evidence row, its BBA and an AUTHORED edge), or inserts the caller's own
claim when it may not attach; the outcomes and the MCP-only transport rule
are on the module doc of `crates/epigraph-mcp/src/tools/novelty_gate.rs`.
The pre-trim text below says such a hit writes nothing, which is stale.

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included.

Quick-store a memory as a testimonial claim (confidence wired as an agent
assessment, 0.6x). For facts you want to recall later. Tags are persisted as
claim labels — queryable via `query_claims_by_label`. The claim is authored by
the calling agent (your own OAuth agent over HTTP, where a caller with no
authenticated principal cannot write; this server's own agent on stdio) and
owned by that agent's personal group, or by its operator's personal group when
the agent is operator-linked: if an operator has revoked that personal-group
membership, the call is refused and writes nothing.

The same refusal applies over HTTP to a caller whose agent has NO live
writable membership at all (e.g. a legacy OAuth client never provisioned a
personal group); before batch H-b such a write landed as this server's agent
instead. It never restores or creates the membership; that is an operator
action. All-or-nothing: the claim, its tags, evidence, trace and
Dempster-Shafer belief commit together; if the belief cannot be wired the call
fails and nothing is written. Only the embedding is best-effort after commit.

If the memory already existed the response carries a deduplicated block {by,
existing_claim_id, inputs_applied, inputs_discarded}; it is absent on a fresh
insert. content_hash: tags are merged, confidence is recorded only if the
existing memory had no reasoning trace, and the belief does not change.
novelty_gate: nothing from this call is written. A response may carry
atomicity {sentences, clause_joins, quantities, conjunct_count, note} when the
text appears to assert several independent things (see
screen_claim_atomicity); it is a warning only, the claim is written as
submitted.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Quick-store a memory as a testimonial claim (confidence wired as an agent
assessment, 0.6x). For facts you want to recall later. Tags are persisted as
claim labels, queryable via `query_claims_by_label`. The claim is authored by
the calling agent (your own OAuth agent over HTTP, where a caller with no
authenticated principal cannot write; this server's own agent on stdio) and
owned by its personal group, or its operator's when operator-linked. A call is
refused with nothing written when that personal-group membership was revoked
or (HTTP) the agent has no live writable membership at all; restoring it is an
operator action. All-or-nothing: the claim, its tags, evidence, trace and
Dempster-Shafer belief commit together; if the belief cannot be wired nothing
is written. Only the embedding is best-effort after commit. When the memory
already existed the response carries deduplicated {by, existing_claim_id,
inputs_applied, inputs_discarded}. content_hash: tags merge, confidence is
recorded only if the existing memory had no reasoning trace, and the belief
does not change. novelty_gate (a near-identical current claim, possibly
another agent's): no claim row is written and your evidence corroborates it
(corroboration {claim_id, evidence_id}), or, when you may not attach to it,
your own memory is inserted (corroboration.refused). If the gate could not
run, gate_skipped {reason} says so. HTTP POST /api/v1/claims runs no novelty
gate. A response may carry atomicity {sentences, clause_joins, quantities,
conjunct_count, note} when the text asserts several things (see
screen_claim_atomicity); a warning only. Details:
docs/architecture/mcp-tool-reference.md#memorize

## get_provenance

One provenance read with two response shapes (backlog 20e616ce). The served
description carries the contract; this section has the parameter rules and
the retirement of the old chain tool.

**`shape`.** `"bundle"` (the default, and what an omitted `shape` means) or
`"chain"`. Any other value, including a different case, is refused as
invalid params before anything is read.

| | `shape="bundle"` | `shape="chain"` |
|---|---|---|
| Output | `{root_claim, entities, topological_order, cycle_detected, max_depth_reached, truncated, budget_exhausted, ..._count, limits}` | `{root, nodes, edges, truncated, cycles}`, nodes in topological order (evidence first, the conclusion last) |
| Edges walked | supports, elaborates, decomposes_to (incoming); supersedes to the predecessor | supports, corroborates, elaborates, decomposes_to (incoming); supersedes (outgoing) |
| `max_depth` | default 5, clamped to 1..=20 | default 4, clamped to 1..=8 |
| `relationships` | refused (invalid params): the bundle walks a fixed set | optional filter over the set above; the direction per relationship is fixed |
| `max_nodes`, `max_content_chars`, `max_output_chars` | applied | ignored; the chain walk has its own 500-node cap and returns full claim content |

The chain shape is the derivation walk the `get_provenance_chain` tool served,
with the same output. Cycles are reported in `cycles`, not raised as errors,
and superseded ancestors are included with `is_current: false`.

**`get_provenance_chain` (deprecated alias).** It keeps its own parameters
(`claim_id`, `max_depth` default 4 clamped to 1..=8, `relationships`) and
returns the chain shape plus
`deprecated: {"use": "get_provenance with shape=\"chain\"", "refuses_from": "2027-01-31"}`.
From 2027-01-31 (the server's UTC date) it is refused before the caller is
resolved, so nothing is read or written: JSON-RPC `-32600` (invalid request)
with `data = {"status": "retired", "surface": "get_provenance_chain",
"replacement": "get_provenance shape=chain", "retryable": false}`. The HTTP
route `GET /api/v1/claims/:id/provenance-chain` is not affected. Both tool
names need `claims:read` over HTTP.
## batch_link_epistemic

Writes up to 1000 `link_epistemic` edges in one call (backlog 2ab4d695). Each
row is a `link_epistemic` request and goes through the same code
(`crates/epigraph-mcp/src/tools/link_epistemic.rs`): the static checks in
`check_link_request`, the endpoint reads through the caller's viewer, the
compound-contradiction guard, the signed idempotent upsert, the savepointed
belief wire and the `edge.added` event. Every row runs on one transaction
stamped with the caller's write identity. The batch adds the following.

**Validation first.** Before anything is written, every row is checked for:
- the static checks that `link_epistemic` refuses with the same text;
- a repeat of an earlier row. A `contradicts` or `corroborates` row in the
  other direction counts as a repeat, because both directions are one edge;
- a `shifted_to` row that reverses an earlier one (migration 358 allows one
  per pair);
- a source or target the caller cannot read, reported as not found, exactly
  as a missing claim is;
- a `contradicts` / `refutes` target that the guard refuses (under
  `EPIGRAPH_CONTRADICT_COMPOUND_GUARD=refuse`). Under `warn`, the row is
  written and carries `partial_contradiction_risk`.

A rejected row has `status: "rejected"`, the error text and, for a guard
refusal, `error_data`.

**Modes.**
- `per_edge` (the default) writes every valid row, each in its own savepoint.
  A write the database refuses, such as a `shifted_to` reversal of an
  existing edge, rolls back that row only and is reported as
  `status: "failed"`.
- `all_or_nothing` refuses the call with nothing written if any row is
  invalid. The refusal's `data.rejected` lists the invalid rows. It also
  rolls back every row if any write or refold fails; `data.failed_index`
  names the row when a write failed. Its rows are written without a per-row
  savepoint, since any failure drops the whole transaction.

**dry_run.** Runs the whole batch on the transaction, reports it, and rolls
it back with `committed: false`. Edges, mass functions, belief caches and
`edge.added` events are not written. Like every call, the dispatch's
`tool.invoked` audit event is still recorded.

**One recompute per target.**
- Each wire stores its mass function and defers the target's belief refold
  (`epigraph_engine::edge_factor::TargetRefold::Deferred`).
- The batch refolds each touched target once, after its last row
  (`refold_target_after_edge_wires`, the same owner-checked refold an
  immediate wire runs). The fold reads every stored mass function of the
  target, so the cache equals the one that the same calls made one by one
  leave behind.
- One exception keeps that equality. A sequential call reads its source's
  cached belief as the earlier calls left it. So a row whose source is a
  target an earlier row wired has that source refolded first; it is refolded
  again at the end only if later rows wire it again.
- `totals.refolds` counts every refold that succeeded.
- In `per_edge` mode, a refold that fails is logged and drops no row. The
  rows stand with their mass functions stored, the target's cache keeps its
  earlier value until the next recompute, and the target's entry carries
  `refold_failed: true`. If the failed refold was of a later row's source,
  that row is wired on the source's unchanged cache (what a sequential call
  reads after its predecessor's refold rolled back) and the source is retried
  at the end. In a batch, a row's `belief_wired: true` therefore means its
  mass function is stored; whether its target was recomputed is the target's
  `refold_failed`. In `all_or_nothing` mode the failure rolls the batch back.

**Response.**
- `{mode, dry_run, committed, totals {requested, created, existing, rejected,
  failed, belief_wired, refolds}, results, targets}`.
- `results` has one row per input edge, in input order. Each row carries
  `link_epistemic`'s fields for a written row (`edge_id`, `owned_by_caller`,
  `belief_wired`, `belief_wired_reason`, `belief_target_claim_id`).
- `targets` lists each touched claim's cached `{belief, plausibility,
  pignistic_prob}` after the batch, and `refold_failed`.

**Cost.** The whole batch is one transaction: it holds row locks on every
touched claim, and each written row opens several savepoints (the edge
upsert, the belief wire and the event each run in one), until it commits. A
large batch therefore keeps many subtransactions open at once; prefer
several batches of a few hundred rows over one of 1000 when other writers
are busy.

## supersede_claim

The full contract the description summarizes, as served before it was
trimmed to fit the description budget:

Create a new claim that supersedes an existing one (semantic versioning).
Old claim's is_current flips to false; new claim's supersedes column points
at the old. NEW CLAIM INHERITS THE OLD CLAIM'S agent_id. NEW CLAIM INHERITS
THE OLD CLAIM'S LABELS, except near-duplicate (the novelty gate's flag on
the old submission); properties are not carried. WHO MAY: scope
claims:write, and the caller must WRITE the group that owns the claim (admin
or writer membership; being its author is not enough), or hold claims:admin
(which admits any claim it can read). A claim the caller cannot read is
reported as not found, exactly like a missing one; one it can read but may
not retire is refused with data.error="not_owner",
data.rule="not_claim_writer" and nothing written. The retirement and the new
claim commit together on one transaction stamped with the CALLER's own
authority (your own OAuth agent over HTTP, where a caller with no
authenticated principal cannot write; this server's own agent on stdio);
only a claims:admin caller on a claim it does not write acts with this
server's agent's authority instead, and only while its token's own client
record still grants claims:admin (a de-scoped or revoked client's token, and
the injected context of an --allow-unauthenticated-http listener, which has
no client record, are refused there with ADM02 and nothing written). The
database refuses a row the stamp cannot write. The follow-on cascade (moving
other writers' edges onto the replacement, invalidating their frozen BBAs)
is administrative: it is reported as cascade.status="deferred" and applied
by the replay timer. dependents lists, on every path (applied or deferred),
each current claim the retired claim supports or corroborates that you can
read, through an edge you can read, read before the cascade: claim_id,
edge_id, relationship, role (a compound's cached belief folds its own BBAs),
truth_value and its cached belief, plausibility and pignistic_prob;
belief_cascade.targets names only those the cascade found a BBA or cache to
repair. Use mark_duplicate to mark a duplicate WITHOUT creating a new claim.

`dependents` is computed on every path, whether the cascade was applied or
deferred. Each entry carries `claim_id`, `edge_id`, `relationship`, `role`
(a compound's cached belief folds its own BBAs), `truth_value` and the cached
`belief`, `plausibility` and `pignistic_prob`.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Create a new claim that supersedes an existing one: the old claim's is_current
flips to false and the new claim's supersedes points at it. NEW CLAIM INHERITS
THE OLD CLAIM'S agent_id. NEW CLAIM INHERITS THE OLD CLAIM'S LABELS, except
near-duplicate; properties are not carried. WHO MAY: scope claims:write and
WRITE the group that owns the claim (being its author is not enough), or
claims:admin. A claim you cannot read is reported as not found; one you can
read but may not retire is refused with data.error="not_owner",
data.rule="not_claim_writer" and nothing written. The retirement and the new
claim commit together under the caller's own authority; a claims:admin caller
on a claim it does not write borrows this server's agent's authority only
while its token's client record still grants claims:admin (otherwise ADM02,
nothing written). The cascade onto other writers' edges and BBAs is
administrative: cascade.status="deferred", applied by the replay timer.
dependents lists each current claim the retired claim supports or corroborates
that you can read, through an edge you can read, read before the cascade;
belief_cascade.targets names only those the cascade repairs. Use
mark_duplicate to mark a duplicate WITHOUT creating a new claim. Details:
docs/architecture/mcp-tool-reference.md#supersede_claim

## batch_submit_claims

The full contract the description summarizes, as served before it was
trimmed to fit the description budget:

Submit multiple claims in a single batch (max 100). Each entry accepts every
submit_claim field: content, evidence_data and evidence_type are required;
methodology, confidence, source_url, reasoning, labels and novelty_threshold
are optional. An entry with no methodology is submitted as
inductive_generalization and one with no confidence at 0.5, as before these
fields existed. Entries are submitted one at a time, exactly as
submit_claim, each on its own transaction. The response keeps submitted (a
count), errors (a count) and error_details, and adds results: one object per
entry in input order, either {index, status: 'ok', ...} carrying that
entry's full submit_claim response (claim_id, truth_value, content_hash,
embedded, and belief, plausibility, pignistic_prob, frame_id when a belief
was wired, and the deduplicated block when the entry matched an existing
claim, as submit_claim documents), or {index, status: 'error', error, kind,
code}, error_details carrying the same {index, error, kind, code} (error the
message, kind one of forbidden, not_found, conflict, invalid, unavailable,
internal, code the refusal code or null). An entry that repeats an earlier
entry of the same batch, or an existing claim, is reported with deduplicated
rather than as a new insert; its inputs_applied / inputs_discarded name only
fields the entry supplied, so an omitted (defaulted) methodology or
confidence appears in neither. A refused entry (an unknown methodology or
evidence_type, a bad label, a refused write) writes nothing, and the other
entries still land. If an operator has revoked the personal-group membership
of the calling agent (your own OAuth agent over HTTP, where a caller with no
authenticated principal cannot write; this server's own agent on stdio), or
(HTTP) the caller's agent has no live writable membership at all, every
entry is refused that way. The membership is never restored or created; that
is an operator action.

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Submit multiple claims in a single batch (max 100). Each entry takes the
submit_claim fields: content, evidence_data and evidence_type are required;
methodology (default inductive_generalization), confidence (default 0.5),
source_url, reasoning, labels and novelty_threshold are optional. Entries are
submitted one at a time, exactly as submit_claim, each on its own transaction;
a refused entry writes nothing and the other entries still land. The response
has submitted and errors (counts), error_details ({index, error, kind, code}
per refused entry) and results, one per entry in input order: {index, status:
'ok', ...} carrying that entry's full submit_claim response (with its
deduplicated block when it repeats an earlier entry or an existing claim), or
{index, status: 'error', error, kind, code}. kind is one of forbidden,
not_found, conflict, invalid, unavailable, internal; code is the refusal code
or null. If the calling agent's personal-group membership was revoked (or,
over HTTP, it has no live writable membership), every entry is refused;
restoring it is an operator action. Details:
docs/architecture/mcp-tool-reference.md#batch_submit_claims

## apply_label_dedup

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Apply a label-family dedup plan you reviewed. Takes the plan_label_dedup
arguments plus plan_hash. Re-plans from live state first and writes nothing
when the family read was truncated (refused TRUNCATED) or the fresh plan_hash
differs (refused PLAN_DRIFT, with the fresh plan to review). Otherwise runs
each unit in ONE transaction as your write identity: a cluster MARKS every
loser a duplicate of its survivor through mark_duplicate's act (the loser
becomes non-current, keeps its labels and evidence, and gains a same_as
identity edge whose properties.dedup records this tool, the matching tier,
run_tag and plan_hash; the cascade runs on the administrative connection or is
deferred), then writes the survivor's labels; a hygiene, close-out or
lifecycle unit writes labels through the update_labels path. A cluster of more
than one owner is never marked, whatever your grant: it fails
CROSS_OWNER_MEMBER and is listed in review. Every member and every write
target must be yours (CROSS_OWNER_MEMBER / TARGET_NOT_OWNED); over HTTP
claims:admin passes ownership, but a mark still needs your own write
authority, as mark_duplicate's: you must write the duplicate and the group
that owns the (still current) canonical (MARK_REFUSED otherwise). A refused
unit writes nothing and later units continue. Returns status applied |
nothing_to_do | refused, per-unit results, counts, review, applied_marks and
applied_units (every label each committed write actually changed): pass both
to revert_label_dedup to undo the apply. Its un-marks need the administrative
(maintenance) connection, which request-serving servers do not hold, so there
no tool reverts a whole apply with marks and undoing a mark takes an operator:
the operator un-marks the apply's marks with the `unmark_duplicate` CLI
(--applied-marks <this response>) on the maintenance DSN, and
revert_label_dedup with applied_units alone reverses the label writes.

## backfill_embeddings

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Generate and store the missing claims.embedding vector for current,
non-telemetry claims that lack one (the is_current AND embedding IS NULL gap
the CLAUDE.md embedding-policy invariant tracks). Server-side, MCP-executable
counterpart to the embed_backfill CLI: the embed stage of the
decomposition-cycle's decompose→embed→cross-source-match pipeline. Selection
is oldest-first so repeated runs drain the gap monotonically. Params: limit
(default 200, clamped 1..=2000), dry_run (default false — count candidates
without writing; safe with no OpenAI key). Returns {candidates, embedded,
failed, dry_run}. Errors if the server has no OPENAI_API_KEY and dry_run is
false. Covers every tenant's claims. A claim sealed or superseded between
selection and store is not given a vector and is counted in failed. Requires
scope claims:admin over HTTP (it reads and writes across every tenant). MOVED
(operator decision D9): a request-serving MCP server holds no maintenance
connection, so the call is refused with nothing written (JSON-RPC -32600,
data.status=moved, not retryable) and names the operator CLI that runs it on
the maintenance DSN: embed_backfill.

## check_already_ingested

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Check whether a paper has been ingested (has a processed_by edge). Returns
{already_ingested, paper_id?, doi, pipeline_version,
matched_pipeline_versions}. Each ingest writes one processed_by stamp per
pipeline version: 'hierarchical_extraction_v2' for a whole document, and
'hierarchical_extraction_v2:ch{n}' for EACH chunk of a chunked ingest
(source.metadata.chapter_index = n). With pipeline_version omitted it matches
the whole-document stamp AND every ':ch{n}' stamp, and
matched_pipeline_versions lists the stamps found; already_ingested=true then
means AT LEAST ONE of them exists, not that every chapter was ingested, so do
not skip a whole chunked document on it: compare matched_pipeline_versions
with the chapters you expect, or pass an exact pipeline_version (e.g.
'hierarchical_extraction_v2:ch3') to check one chunk. A chunked document
ingested by an older server may carry only its first chunk's stamp, so false
for a later chunk is not proof that chunk is missing: re-running
ingest_document_spine with that chunk's extraction is safe, lists its
already-present paragraphs in paragraphs_deduped and only the missing ones in
new_paragraph_paths, and writes the chunk's stamp (query_paper's claim_count
is paper-wide and cannot answer for one chunk). Useful as a quick pre-flight
read before calling ingest_document_spine. Note: with node-level dedup,
already_ingested=true means the spine was previously run — it does NOT mean
all atoms are present. Use ingest_document_spine to discover which paragraphs
are new. The edge persists, so it cannot confirm a background (wait: false)
ingest_document / ingest_document_inline of a document that was ingested or
spine-ingested before; use query_paper's claim_count for that. Read-only.

## countersign_authorship

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Countersign an authorship another ingester named you on: confirm or decline
it. When an ingest names an author it neither is nor operates, that authorship
is the ingester's word, marked pending_countersign (query_paper, get_claim's
pending_authors, the agent card's pending_authored_papers). Only the named
agent itself, or its live human operator (its operator link while not retired,
else its unrevoked client allowance; pass agent_id), may act on it. confirm:
the naming stops being pending everywhere (the card counts the paper under
authored_papers, get_claim lists you as a primary author where that ingest
recorded you, query_paper clears the flag); the ingester's asserts it never
wrote for you are not added, so asserted_claims does not move. decline: the
naming is retracted and is never shown again; it never stops your own later
ingest of the document. The signed edge is not edited: the decision is
recorded beside it, and every act is audited. Returns {paper_id, decision,
changed: [{edge_id, ingested_by, outcome}]}; nothing pending (never pending,
already confirmed or declined) returns changed: [] with a message and writes
nothing. Refused, with nothing written, for anyone else.

## export_provenance_prov_o

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Export one claim's provenance as a W3C PROV-O JSON-LD document (the
export_provenance operator CLI's document, bounded): the claim and its
ancestors as prov:Entity, one hop of supersedes predecessors, each claim's
authoring agent as prov:Agent with a prov:Attribution, and the edges among
them as prov:Relation with the internal relationship mapped to its PROV-O
predicate (derived_from -> prov:wasDerivedFrom, supersedes ->
prov:wasRevisionOf, ...). The ancestor walk follows derivation edges into a
claim (derived_from, derives_from, generated, uses_evidence, supports,
elaborates, decomposes_to; up to max_depth, default 5, at most 20); refutes,
contradicts, corroborates and a successor's supersedes are not ancestry and
are not walked. Only mapped relationships become relations: an ancestor
reached over an unmapped one (supports, elaborates, decomposes_to) is an
entity with its attribution and no relation, and parallel rows of one edge
fact are one relation. Bounded: at most max_nodes claims (default 50, at most
200), nearest-first, and each entity's content clipped to max_content_chars
(default 500, at most 4000; a clipped entity carries content_truncated and
content_chars). `truncated: true` means the export is incomplete: the node cap
cut it, or a claim you can read lies past max_depth (`depth_truncated: true`
says it was the depth). The applied limits are echoed as `limits`. Read-only.
The export holds only claims you may read: a claim you cannot read is absent
from every list and its id appears nowhere in the document, even when a
visible edge points at it. A root claim you cannot read is reported as not
found, the same as an id that names nothing.

## find_workflow

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Search for existing workflows by goal using semantic search. Searches BOTH
workflow stores — flat `workflow`-labelled claims and hierarchical `workflows`
rows (what `store_workflow` / `ingest_workflow` write) — and returns one list
ranked by similarity. Hierarchical workflows whose steps cannot be resolved
are withheld rather than returned with an empty `steps` array. For a
hierarchical result, `steps` is the frozen plan text recorded at ingest, not
the current step versions: `has_evolved_steps` is true when a step has since
been evolved (evolve_step), `evolved_steps` lists each such step with its
current head (`head_claim_id`, `head_content`: the newest head with
is_current=true, the one evolve_step acts on; `is_current` is false when every
head of that step is retired; `pending_resolution` when concurrent heads
exist), and `latest_generation` is the newest generation of the same
canonical_name (a newer generation exists when it exceeds `generation`). Use
find_workflow_hierarchical with resolve_to_latest=true for the full per-step
head view. A hierarchical result also lists `references`: the in-force
workflow references you can read (invokes, depends_on, related_to,
alternative_of), each with its `direction` (outgoing, incoming, or mutual for
the symmetric two), the other workflow's id, canonical_name, generation and
goal, and for a step claim's invokes `via_step_claim_id`. A flat result may
carry `promotable` with `promotion_basis: "self_reported"`: advisory only,
computed from outcome reports callers submitted themselves, with no
independent review.

## link_alternative

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Promote two existing claims into a mutually-exclusive alternative_of pair —
the symmetric edge suggest_alternative_sets tells you to submit but
link_epistemic/link_hierarchical cannot create — or, with source_type and
target_type both "workflow", mark two rival workflows reaching the same goal
(both must be readable and public, and you need authority over claim_a's
workflow, as add_step does; find_workflow and find_workflow_hierarchical list
the pair). Direction-agnostic and idempotent on the unordered {claim_a,
claim_b} pair (migration 042's symmetric index): re-runs return the existing
edge_id with created=false. Optional target_claim_id (the shared target the
two claims are rival supporters of) and rationale are validated and stored on
the edge. Deliberately inert at write time — the belief effect of an
alternative set flows later through CDST max-plausibility combine over the
alternative_set view, not a Dempster re-wire here. All-or-nothing, on one
transaction with the calling agent (your own OAuth agent over HTTP, where a
caller with no authenticated principal cannot write; this server's own agent
on stdio)'s write authority: an edge touching a group-private claim you cannot
read is reported as not found, and one touching a group-private claim owned by
a group the calling agent cannot write (another agent's private claim) is
refused with nothing written.

## list_workflows

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Enumerate every workflow you can read, page by page, with no text filter: the
exhaustive walk find_workflow and find_workflow_hierarchical (similarity /
keyword search, which miss workflows whose goal and name lack the query words)
are not. One entry per hierarchical LINEAGE (store "hierarchical": its head,
the highest generation you can read, with canonical_name, generation,
`generations` = how many generations of it you can read, goal, parent_id,
created_at, truth_value, `retired_at`, `head_deprecated` = deprecate_workflow
retired the head (its `retired_at` is set; truth_value is belief, not
lifecycle), and `live_workflow_id` / `live_generation` = the highest
generation you can read that is not retired, which is the generation
find_workflow and find_workflow_hierarchical still return when a newer one was
deprecated, null when none is), ordered by canonical_name; then one entry per
flat `workflow`-labelled claim (store "flat": workflow_id, content,
truth_value, labels, is_current), ordered by id. Pass the returned
`next_cursor` back as `cursor` until it is null; each lineage is listed once
even if it gains a generation while you page. A walk is not a snapshot: a
lineage or flat workflow created while you page is missed if it sorts before
your cursor (by canonical_name, or by its random claim id). By default
deprecated workflows are left out (a lineage every readable generation of
which is retired, a flat claim that is not current); a lineage whose head is
deprecated but which still has a live generation IS listed by default, flagged
`head_deprecated`. include_deprecated=true lists the deprecated ones too,
flagged `deprecated`. Group-private workflows are listed only to readers of
their group. Steps are not included: read a workflow's plan with
get_workflow_plan.

## patch_claim

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Patch a claim atomically (trace_id, properties JSONB merge, label add/remove).
FAST PATH — does NOT emit provenance. Use REST PATCH /api/v1/claims/:id if
audit trail required. When the caller is authenticated (HTTP), the whole patch
requires claims:admin or ownership of the claim, as PATCH /api/v1/claims/:id
does. All-or-nothing: the whole patch lands or nothing does. A claim you
cannot read is reported as not found. A claim owned by a group the calling
agent (your own OAuth agent over HTTP, where a caller with no authenticated
principal cannot write; this server's own agent on stdio) cannot write
(another agent's claim) is refused with nothing written. With a claims:admin
token (HTTP) a claim owned by a group you cannot write is written through the
AUDITED ADMIN PATH instead: the write records you (the admin) as principal,
never the claim's author, and a security_events audit row (claims.admin_write)
names you, your token, the claim and the before/after state; it requires a
live claims:admin grant on your token's own client record, and is refused with
nothing written otherwise. On an --allow-unauthenticated-http listener the
injected context carries claims:admin but no client record, so a claim owned
by a group this server cannot write is refused there (ADM02) with nothing
written. Adding or removing 'resolved' needs ownership on stdio too (the
author, or an agent linked to the same operator; a server with no declared
signer identity may retire only claims it authored). The response's admin_path
field says which path ran.

## patch_edge

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Update an existing edge in place: retire it by closing its lifecycle window
(valid_to) and/or shallow-merge a JSON object into its properties. MCP-native
wrapper for PATCH /api/v1/edges/:id — before this tool the only way to act on
a mislabeled edge from MCP was raw OAuth + curl. At least one of valid_to /
properties is required; properties must be a JSON object (a non-object would
silently convert the JSONB column to an array via Postgres `||`). valid_to
accepts an RFC3339 timestamp or the literal "now" (resolved server-side, since
an MCP client has no wall clock). Retiring is the NON-DESTRUCTIVE correction:
the row and its audit history survive. Emits edge.updated, plus edge.retired
when valid_to is set. NOTE: this does not invalidate the Dempster-Shafer mass
function that edge creation wired onto the target claim — the target's cached
belief still reflects the retired edge. The update and its events commit
together, with the calling agent (your own OAuth agent over HTTP, where a
caller with no authenticated principal cannot write; this server's own agent
on stdio)'s write authority: an edge the CALLER cannot read, or one owned by a
group the calling agent cannot write (one touching another agent's private
claim), reports not found and nothing is written. Over HTTP (authenticated)
the patch also requires ownership of the edge's SOURCE claim, whose author
asserted it: you authored that claim, you are its author's operator, or your
token carries claims:admin; an edge whose source is not a claim needs
claims:admin. Anyone else is refused with nothing written.

## plan_label_dedup

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Plan a label-family dedup pass over an operational INDEX family (label dedup
is index bookkeeping, never a merge of knowledge claims: mark those one by one
with mark_duplicate). READ-ONLY. The family and its rules come from a dedup
profile (schema label-dedup-profile/v2, every family declared family_kind
'index') pinned by profile_hash, and every family it names must be on this
server's index-family allowlist (EPIGRAPH_LABEL_DEDUP_INDEX_FAMILIES; empty
refuses all, FAMILY_NOT_ALLOWED / FAMILY_NOT_INDEX before any family read): on
stdio a profile_path under this server's profile root
(EPIGRAPH_MCP_PROFILE_ROOT), and profile_hash must equal the server's pin
(EPIGRAPH_MCP_PROFILE_PIN) when one is set; over HTTP inline profile_json; or
profile_claim_id, a claim (read as you) whose content is the profile's exact
bytes, over HTTP or, under a pin, on stdio. profile_source reports which.
Reads every CURRENT family claim YOU can read (rows you cannot read are
invisible), in id order, up to max_claims (default and server cap 5000; a
larger request is clamped and reported), each with the duplicates its own
owner already marked onto it (their fields, such as a later deadline, count
where the claim's own do; another owner's are ignored and listed in
coverage.foreign_duplicates_ignored). Returns plan_hash, coverage (members,
truncated, snapshot_at), hygiene, clusters (survivor, losers, carried ids),
review_pairs, vetoed_chains, past_due, lifecycle, signal sections, the write
units apply would run (label writes, and per cluster the losers it marks
duplicates of the survivor), write_check (per write target, whether your
identity may write it) and unit_check (per unit, whether it is predicted to
apply: every member owned, ONE owner across the cluster, else review, and per
mark whether your own write authority admits the dedup act). plan_hash covers
profile_hash, run_tag, as_of, sections and the units (marks included) only.

## publicize_claims

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Make team or private claims PUBLIC (readable by every authenticated agent).
Only a live ADMIN of each claim's owning group may do this; a plain writer or
a reader is refused, and so is an operated agent (an agent with an operator
link or a client allowance), even one that is itself an admin: its human makes
the call. Sealed (encrypted) claims are refused. All or nothing: if any claim
is not found, not readable, sealed or not yours to publish, nothing changes
and the error lists each refused claim. The owner group stays the same. The
claims' unpinned evidence and reasoning traces become public with them, and
edges between claims that are now public become public too. An edge someone
declared group-only, and evidence an operator hid, stay as they were. Requires
a reason, recorded with your identity in a claim.publicized audit event.
Instead of claim_ids, a selection {root, edge_types, direction, max_depth}
publishes a root and what it decomposes_to and supports (by default): every
claim reached that you may publish goes with it, and every one you may not is
a boundary, listed with its reason, left untouched and not walked through.
dry_run: true returns that plan and changes nothing. Returns {results:
[{claim_id, outcome: publicized | already_public}]}, and for a selection or a
dry run also {dry_run, plan: {selection, claims, boundaries, capped,
effects}}.

## query_paper

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Look up a paper by its DOI, returning its title, claim_count, the ingests of
it, and ONE ingest's own authors and claims. Every ingester of a document
writes its own record of it, so a listing is always one ingest (ingested_by):
that ingest's authors next to that ingest's claims, never another's. ingests[]
names every ingest {ingested_by, asserted_claim_count, first_written_at},
oldest first, at most ten (ingests_truncated); pass ingested_by to list
another one (default: the first). authors[] lists only that ingest's
authorships in force (an author the operator replaced is gone), in the
document's author order: {agent_id, name, position, pending_countersign,
ingested_by}. pending_countersign=true marks an author the ingester named
without being or operating them: the ingester's word (ingested_by names it),
not the person's authorship. claims[] is one page (limit, offset, has_more) of
that ingest's claims, each with created_claim (true: THIS ingest created the
claim, so its document's authors are its primary authors; false: the ingest
found the claim already there). A claim the ingest asserted stays listed, with
is_current=false, after a supersede or duplicate mark. Authors and claims are
read only as the document ingest wrote them; asserted_claim_count counts the
listed ingest's claims, and claim_count is the larger of the claims any ingest
of the paper asserts and the claims labelled doi:<doi> (a presence signal for
a partial ingest, not provenance).

## query_undecomposed_claims

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

List claims that have NEVER been decomposed — claims that are neither parent
(source) nor child (target) of any decomposes_to edge. These are standalone
claims from non-hierarchical paths (memorize, submit_claim, legacy imports).
Excludes host-telemetry claims and content <=10 chars. Ordered oldest-first.
Step 1 of the 'Process undecomposed claims through decomposition pipeline'
workflow. Each row carries looks_atomic. Rows with looks_atomic=true are
terminal by policy (one sentence, at most 160 chars): decompose_claims skips
them by default, they never get a decomposes_to edge and so stay in this list,
and they are NOT a backlog or a defect; do not file them. Feed only
looks_atomic=false claim_ids to the decompose_claims CLI. This list's row
count is not a progress measure; decompose_claims' selection line (eligible
claims) is. Each row also carries conjunct_estimate (a deterministic estimate
of how many independent assertions the text makes) and conjunct_signals (the
rules behind an estimate above 1: sentences, semicolon, coordination,
enumeration, respectively). Both are advisory: they change neither
looks_atomic nor what decompose_claims selects, and a looks_atomic=true row
stays terminal whatever its estimate.

## recompute_beliefs

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Recompute cached claim beliefs (Bel/Pl/BetP/conflict) from current
mass_functions state. Each claim's cache is written from ONE owner frame,
chosen among the frames holding the claim's input BBAs (stored combination
results are not inputs), a frame with an input the cache may fold (every
source at least as widely readable as the claim) before one without, and then:
binary_truth if the claim has an input there, else claim_validity, else the
frame the cache already records (belief_frame_id) while it still holds an
input, else the frame holding the claim's earliest input (ties by frame id).
No other frame name plays a part, and no frame is created. The in-server
sibling of the epigraph-recompute-belief CLI. Target by `claim_ids`
(explicit), `labels` (e.g. a paper's claim set), or neither (bulk over all
claims with BBAs, bounded by `limit`). Use after ingest or after editing
calibration.toml / per-frame overrides so the cached scalars catch up to the
combine path. Each claim's cache is recomputed in its own transaction;
claims_recomputed and frame_writes count only claims whose cached belief
columns (belief, plausibility, pignistic_prob, mass_on_empty, mass_on_missing,
belief_frame_id) were actually written and committed, and a per-claim failure
is rolled back and listed in errors. Requires scope claims:admin over HTTP (it
reads and writes across every tenant). MOVED (operator decision D9): a
request-serving MCP server holds no maintenance connection, so the call is
refused with nothing written (JSON-RPC -32600, data.status=moved, not
retryable) and names the operator CLI that runs it on the maintenance DSN:
recompute_claim_belief.

## report_workflow_outcome

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Record what actually happened when you used a workflow. success=true means the
workflow's goal was achieved (every gate and check passed), not merely that
every step ran; a run whose gates or checks failed is success=false. For a
workflows-table id (what `store_workflow` / `ingest_workflow` return) it
delegates to `report_hierarchical_outcome` and has that tool's response and
semantics (including where a report from a caller without authority over the
workflow is stored and that it does not count toward promotion): counters plus
per-step rows written all-or-nothing (an error writes nothing), no evidence,
no belief change, NOT idempotent (do not retry a call that succeeded), and
execution_log[].step_index mapped to the steps you can read in original plan
order (an index that matches none is recorded with a null step_claim_id and
listed in unresolved_step_indices). Legacy flat workflow claim IDs are still
supported: there the run is recorded as evidence plus a Dempster-Shafer truth
update, all-or-nothing (an error writes nothing, so an identical retry is
safe). On a PUBLIC flat workflow claim owned by a group the calling agent
(your OAuth agent over HTTP; this server's agent on stdio) cannot write (most
shared workflows), the outcome evidence and its BBA are owned by the calling
agent's own group (its operator's group for an operated agent) and stay
public, the claim's cached belief is recombined through an audited path when
it carries binary_truth or has no cache (cache_written; warning otherwise),
and the claim's truth_value is NOT written (truth_written=false,
truth_after=truth_before). A group-private workflow claim the calling agent
cannot write is refused.

## retire_match_candidate

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Retire a promoted match candidate: RETRACTS the matcher edge (closes valid_to
— the row and its properties.decided_by survive, so the original promoter
stays recoverable), deletes the factors/bp_messages/BBAs derived from it,
flips the candidate to stale, and, when the retirement withdrew anything (an
edge, factor or edge-keyed BBA), re-derives both endpoints' cached belief from
the BBAs that survive (an endpoint no BBA backs has its cache cleared;
reported as `belief_cascade`, which is empty for a candidate never promoted or
already retired). Retirement is administrative end to end: the flip, the edge
retraction and the derived-row deletes run together on the server's
maintenance connection and are audited. Without one nothing changes and the
retirement is recorded as a deferred request for the operator's replay (the
result's `retired` and `cascade` say which: applied, deferred or failed, or
obsolete when the candidate was decided again after the request: closed, never
retried). Requires claims:admin, unlike promote/reject on
decide_match_candidate: retirement withdraws an assertion another principal
made, which is the same class of act as supersession. Honours read-only mode.

## retract_bba

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Retract ONE mass function (BBA) by its id, with a reason. A retracted BBA is
excluded from every belief fold and read (DS combine, scoped and perspective
belief, the atom cache, BetP) and is kept, with who retracted it, when and
why, for audit; the claim's cached belief is then recomputed from the BBAs
that remain, in the same transaction (belief_recomputed says whether a cache
was written), or, when none remains, set to the explicit vacuous value Bel 0,
Pl 1, BetP 0.5, not_enough_info (belief_vacated), and the stored scoped
beliefs that folded the retracted BBA (the global scope, its own perspective's
and those of communities counting that perspective) are deleted
(scoped_beliefs_cleared; the next evidence write on that claim and frame
stores fresh ones). Only a writer of the BBA's owning group may retract it, or
a caller whose token carries claims:admin and whose token's own client record
still holds that grant (recorded as arm=admin). A BBA you cannot read reports
not found, exactly like a random id; one you can read but may not retract is
refused; neither writes anything. The first retraction writes one
security_events audit row (mass_functions.retract) holding the row as it was;
retracting it again changes nothing and answers status=already_retracted. A
retracted BBA keeps its key: a later write of the same claim, frame, source
agent and perspective_id (for example resubmitting through submit_ds_evidence)
is refused with an error coded RT07 and changes nothing; unretract_bba
(audited) is the only way back. Written with the calling agent's write
authority (your own OAuth agent over HTTP, where a caller with no
authenticated principal cannot write; this server's own agent on stdio).

## set_source_reliability

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Set a perspective's source-reliability map (evidence-type tag -> alpha in
[0,1]) — the frame-function lens read by scoped_belief /
get_perspective_belief, so two observers weight the same evidence differently.
An empty map clears the override. Keys are matched against each BBA's
evidence_type lowercased and strict-key: a key that is not lowercase, or not
in the evidence-type vocabulary, is still stored but is returned in
unknown_keys (with one sentence per key in warnings). A key that is not
lowercase never applies. A lowercase key outside the vocabulary matches no BBA
any ingest or edge path writes, but it DOES weight BBAs submitted through
submit_ds_evidence with that same unrecognised evidence_type, which that tool
accepts (it reports them in its own unknown_keys). Both fields are omitted
when every key is known. Unknown keys are a warning, never a refusal. Written
with the calling agent's write authority (your own OAuth agent over HTTP,
where a caller with no authenticated principal cannot write; this server's own
agent on stdio): a perspective you cannot read reports not found, one you
cannot write is refused, and neither writes anything. Over HTTP it also
requires the perspective's owner, the owner's operator, or claims:admin.

## submit_bug_report

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Report a bug to the platform operators, whether or not you can read their
backlog. WRITE-ONLY: the report is filed as ONE claim authored by you (your
own OAuth agent over HTTP, where a caller with no authenticated principal
cannot write; this server's own agent on stdio), owned by the instance's
bug-intake group and visible only to that group, so you cannot read it back
with get_claim, recall or any query; list_my_bug_reports shows your own
reports and their labels. Labels: backlog, bug-report, intake, plus
severity:<x> and component:<x> when given (triage decides everything after
that). The answer is always {claim_id, submitted_at} and nothing else: there
is no dedup, no similarity check and no hint about other reports, so filing
something already reported is harmless. Refused with nothing written when the
instance has no intake configured, when you are not an agent bound to a human
operator (or are a system agent), when the title or description is empty or a
field is too long (title 200 characters, description and repro 20480 bytes,
evidence 51200 bytes), or when you have filed too many reports in the last
hour or day. Never put secrets in a report.

## unmark_duplicate

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Reverse a mark_duplicate: the claim is current again (supersedes cleared,
re-embedded best-effort), its same_as identity edge is retracted, and the
dedup's repair is undone from the record the repair kept (edges re-pointed
back onto it, its mass functions returned with their old ownership, edges and
mass functions the repair retracted or deleted restored, frame bindings it
added to the canonical removed); both claims' belief is then re-derived. Rows
a later write has changed are left as they are and counted as drifted. WHO
MAY: as mark_duplicate (scope claims:write, and write authority over the
duplicate's AND the canonical's owning groups, or claims:admin); the caller's
authority is proved on a transaction stamped with its own identity, then the
act and the reversal commit together on the server's administrative
connection, audited as cause "undedup" naming the caller. Only a claim a dedup
marked (one with an in-force same_as identity edge to the claim it supersedes,
and a recorded repair or a still-pending one, or a legacy fuzzy_dedup_claims
mark whose edge backfill_dedup_identity_edges reconstructed: nothing to
restore, reported as cascade.touched.legacy_mark) can be un-marked; anything
else is refused with nothing written and the reason. A canonical superseded or
consolidated since the mark is followed to its current replacement
(current_canonical_id) and the duplicate is restored against it; the caller
needs the same write authority over every claim of that chain as over the
canonical. REQUIRES the administrative connection: an un-mark cannot be
deferred to the replay, so a server without it refuses the call before writing
anything.

## unretract_bba

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Un-retract ONE retracted mass function (BBA) by its id, with a reason: the
only way a retracted BBA becomes live again (a write to its key, the same
claim, frame, source agent and perspective_id, is refused with RT07 while it
is retracted). It folds again with the masses it was retracted with; the
claim's cached belief is recomputed from the live BBAs in the same transaction
(belief_recomputed), and the stored scoped beliefs of its claim and frame that
will fold it again (the global scope, its own perspective's and those of
communities counting that perspective) are deleted (scoped_beliefs_cleared;
the next evidence write stores fresh ones). The same authority as retract_bba:
a writer of the BBA's owning group, or a caller whose token carries
claims:admin and whose token's own client record still holds that grant
(arm=admin); either may un-retract a retraction the other made. A BBA you
cannot read reports not found, like a random id; one you can read but may not
un-retract is refused; neither writes anything. An un-retraction writes one
security_events audit row (mass_functions.unretract) with the reason and the
row as it was; a BBA that is not retracted answers status=not_retracted and
changes nothing. Written with the calling agent's write authority (your own
OAuth agent over HTTP; this server's own agent on stdio).

## update_labels

**Before the 2026-12-14 trim.** The served description now carries the
contract under the 1,500-character cap that trim targeted (now a
3,000-character backstop, ruling b5a6b4b5); the text it carried before
that trim (backlog a4fd4332) follows verbatim.

Atomically add and/or remove labels on an existing claim. Idempotent. Over
HTTP (authenticated) the WHOLE label mutation requires ownership of the claim,
as patch_claim and PATCH /api/v1/claims/:id/labels do: you authored it, you
are its author's operator, you act for its author or its author's operator
through a live delegated run token, or your token carries claims:admin; anyone
else is refused with nothing written, whatever the labels. On stdio only the
'resolved' label is gated (adding or removing it needs you to be the author or
an agent linked to the same operator as its author; a server with no declared
signer identity, i.e. no --agent-key / --agent-model, may retire only claims
it authored), and every other label is ungated. When claims:admin is what
admits you (HTTP) and the claim is owned by a group you cannot write, the
write goes through the AUDITED ADMIN PATH: it records you (the admin) as
principal, never the claim's author, and a security_events audit row
(claims.admin_write) names you, your token, the claim and the before/after
state; it requires a live claims:admin grant on your token's own client
record, and is refused with nothing written otherwise. On an
--allow-unauthenticated-http listener the injected context carries
claims:admin but no client record, so a claim owned by a group this server
cannot write is refused there (ADM02) with nothing written. The response's
admin_path field says which path ran.

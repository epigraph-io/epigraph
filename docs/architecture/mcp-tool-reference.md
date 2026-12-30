# MCP tool reference: the mechanics behind the tool descriptions

MCP clients use progressive disclosure: an agent loads a tool's description
only when it looks that tool up, so a description is not held to a tight
length. It must be properly descriptive: its first sentence says plainly
what the tool does, and the rest carries what an agent needs to call it
correctly: the inputs, how they interact and their defaults, what the call
writes, what it refuses and with which codes, the response fields and the
options that change the response's shape, the wait/queued semantics, and
when to use a neighbouring tool instead. Deeper mechanics, edge cases and
history (batch names, migration numbers, old bugs) live here, one section
per tool. Each description that has a section names it at its end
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
2026-12-14). The usage detail the 2026-12-14 trim took out is back in the
descriptions; where a description still leaves out part of its pre-trim
text, the tool's section keeps that text verbatim.

## The `data` of an error

Every tool error carries `data` with `kind` (`forbidden`, `not_found`,
`conflict`, `invalid`, `unavailable` or `internal`) and `code` (a refusal code,
or null). One code is an instruction to the client: `lock_conflict`, with
`retryable: true` beside it, says that the database stopped the call over a
lock another change held, that nothing was changed, and that the same call can
be sent again. Recognise it by the code, not by the words or the kind. The
exact answers, and which tools give them, are in
[`docs/conventions/lock-conflict-retry.md`](../conventions/lock-conflict-retry.md).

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
mass function is never re-added.

**Edge factors.** A relationship that carries belief (`supports`,
`contradicts`, ...) moves its target's belief through a mass function of its
own, the edge factor: a snapshot of the source's belief when it is wired. The
factors are wired after the atoms' mass functions, each claim's incoming
relationships before its outgoing ones, so a first ingest and a re-ingest
store the same masses. Atoms and factors are wired after the document is
committed, in short transactions of at most ten, so another writer of a claim
waits for one of those, not for the whole wiring. (The walk before them is one
transaction: a claim it labels stays locked until it commits.) When the wiring
stops part way, what it committed stays and a re-ingest wires the rest in the
same order.
`edges_missing_factor` counts the relationships that still wait for a factor.
One whose source can hold no belief (a thesis, section or paragraph that
nothing supports) is not counted.

**A belief write that fails.** An atom's mass function or an edge factor whose
write fails is undone alone and listed in `belief_write_failures` (`kind`:
`claim` or `edge`, and its `id`). No factor is taken from a claim that is
incomplete for it, or from any claim the document's relationships lead to from
there: those relationships stay in `edges_missing_factor` until a re-ingest
completes the claim. An atom's write refused because its mass function was
retracted (RT07) is listed too, but holds nothing back. A batch that loses a lock conflict
is repeated a few times first; when the conflict outlasts that, the wiring ends
there and `belief_wiring_stopped` says `lock_conflict` (`error` for any other
cause). A conflict in the walk itself is not repeated: the call fails with
`lock_conflict: true`, nothing of the document is stored, and it can be sent
again. A factor is taken once: when a re-ingest adds to
a belief that a stored factor was taken from, `edges_outdated_factor` counts
that factor, and only that ingest can count it. The three fields are left out
when there is nothing to report.

**Which claim an atom resolves to.** A public ingest resolves an atom only to
an existing PUBLIC claim with the same text: a current one before a retired
one, then the one this document already asserts, then the one under the id
derived from the text, then the oldest. When there is none it writes a public
atom of its own. That atom's id is usually, not always, the one derived from
the text: read it from the graph, do not compute it. When only a retired claim
holds the text it is still used, and `converged_atoms_retired` counts it.

**The document key.** `source.doi`, else a `source.uri` that names an
identifier. A resolver link, a publisher's page with the DOI in its path
(`https://<host>/doi/10.x/y`, `/doi/pdf/...`, `/doi/10.x/y/full`) and the bare
DOI are one key; a link's query, fragment and trailing `/` are not part of it,
and its `%2F` is a `/`. A supplement's page (`/doi/suppl/...`) keeps its own
key. Every spelling of
an arXiv paper, old-style ids (`hep-th/9901001`) included, is the key
`10.48550/arXiv.<id>` without a version. A uri on another site is searched for
an arXiv id only when it names arXiv.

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
`min_truth` of `GET /agents/:id/claims` answer 400.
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
which an earlier ingest may have set, or the one this ingest gives it (`null`
when the paper has none and belongs to a group you do not write: an ingest
changes no field of such a paper, and the waited answers' `paper_title` is
`null` for it too). The task is all-or-nothing too, but a
failure reaches only the server log (nothing is written, and retrying is
safe). To confirm a queued ingest landed, compare
`query_paper(document_key)`'s `claim_count` before and after: a new document
is not found until the task commits, and `check_already_ingested` is already
true after `ingest_document_spine` or any earlier ingest of the same
document. The queued acknowledgement carries no `authors[]`.

**How many at once.** Each server runs one document ingest at a time for each
author, `ingest_document`, `ingest_document_spine` and queued ones included,
and at most a quarter of its connection pool's size in all (2 of the default
10). One more is refused at once with `data.kind` `unavailable` and
`retryable: true`, and nothing is written: send it again once the running one
has ended. The HTTP routes have the same two limits and answer 503.

**Idempotence and convergence.** Structural nodes (thesis, section,
paragraph) are keyed on (document key, title, structural path, text) and atoms
on content hash. (A document ingested before the key was part of the id keeps
its recorded ids.) Re-ingesting a full paper after its abstract was ingested is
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
computed}` (with `wait: false` only the server log shows it). Only an agent
that writes the paper's owner group records a digest: a Tier-1 ingest by
another onto a paper that has none completes, and the result carries
`source_digest_not_recorded: true` (with `wait: false` only the server log
shows it). A Tier-2 ingest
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
- Idempotent PER DOCUMENT: structural nodes are keyed on (document key,
  title, structural path, text), so re-running the spine on a paper whose abstract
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
  `source_digest_mismatch` or `source_digest_not_recorded`, as in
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

- Stdio only. The file is read from the server's own disk, so over HTTP every
  call is refused, before the path is read and with the same answer whatever
  the path is. Pass the extraction to
  [ingest_document_inline](#ingest_document_inline) instead.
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

**Matching on ORCID.** `source.authors[].orcid` (optional) is the author's
ORCID iD as the source states it: `0000-0002-1825-0097`, the same without
dashes or with a lower-case `x`, or the `https://orcid.org/...` URL. Authors
are matched on it: every entry with that ORCID is the one author node the
ingest recorded for it (`reused_orcid`, or `created_orcid` the first time),
whatever the spelling of the name, and two ORCIDs are two authors, whatever
the names. The entry's `orcid` in the result is the canonical form. An ORCID
an agent states on its own profile is not matched, and the ingest does not
say whether one exists: to name a registered agent, use `agent_id`. A `team`
or `private` ingest matches inside its owning group. Never fill in an ORCID
from a name; leave it out when the source does not state it.

The author node carries one name, the spelling of the ingest that created it.
A later paper that spells the author otherwise is ingested as usual and does
not rename the node: the entry reports the node's name in `stored_name`, so
check then that the ORCID is that person's. `query_paper`, a claim's `paper`
block and `GET /api/v1/papers` list each paper's author under that paper's own
spelling; the agent card and the graph views show the node's name. No route
renames an author node: `PUT /api/v1/agents/:id` changes the caller's own
record only, for an administrator too.

**Refused before any write:** an unknown id, a system identity, a role node,
an id on a placeholder name, the same id twice, an id that is another entry's
author node, an ORCID that is malformed or fails its check digit, on a
placeholder name, beside an `agent_id`, or given twice, and a replacement
(below) this server cannot make.

**Without `agent_id` or `orcid`** an author is known by name only: the node
the document ingest itself created for that name (reused, or created), never
another agent that shares the name, never a node known by ORCID, and never
one of another spelling (letters outside ASCII count; case, spacing and ASCII
punctuation do not). When the document already lists a node for that name
which is not shown to be the ingest's own, it stays listed and gets nothing
new (`kept_unverified`, no asserts): give the author's `orcid` to credit the
work. That is the usual case for a node made before the document walk ran in
one transaction, whose history does not show the ingest made it: a NEW document
naming that author gets a second node, and the older one stays as it is.
When THIS ingester attached an `agent_id` or gave an `orcid` for the same name
(case, spacing and ASCII punctuation aside) on an earlier run, that author
stays (`kept_attached`, `kept_orcid`) while the name is one entry of the
document and one author of it as this ingester listed them. When this ingester
gave several authors of the name and the entries are no more than those (an
author another entry names by `agent_id` or `orcid` counts for that entry
only), nothing says which is meant, not even the exact spelling: no author is
added, the entry shows the one at its position (`kept_ambiguous`, no asserts)
and the others in `also_at_position`; give the `orcid` or `agent_id` to credit
the work. With more entries than authors, or an author this ingester lists by
the name alone, the entry is an author known by name. Another ingester's
attachment, pending or not, is not kept; it is only listed in
`also_at_position`. A name-derived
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

**An ORCID that arrives later.** Re-ingesting with an `orcid` and the entry's
SAME spelling replaces the entry's name-derived author in the same way, with
the same refusal here and the same operator `ingest-document` CLI remedy, when
the name-derived author was listed by YOUR ingests only. Another ingester's
listing is never touched by yours: the ORCID's author is then added beside it,
and the entry lists the other in `also_at_position` until an operator runs the
replacement. `epigraph-operator author-orcid-report` lists the papers with a
DOI whose authors have no ORCID yet.

**What `get_claim` shows after a replacement.** A claim's `authored_by`
names, as its primary authors, the authors its creating ingest RECORDED when
it created the claim, and a replacement does not rewrite that record. The
replacing author's authored edge names the author it replaced
(`properties.replaces_author`, a reserved key only the operator replacement
writes). When that author already had an authored edge from the same ingester,
that signed edge is left as it is and the key goes on a separate signed
`author_replacement` edge from the replacing author to the paper, which counts
as long as that ingester's authored edge of the author is in force. (Beside an
authored edge no ingest marked, written before ingests marked their edges, the
replacement writes the ingester's own authored edge with the key instead,
unless that ingester's edge of the author was declined or retracted, or any
ingester's was retracted: a replacement never brings an authorship back.)
`authored_by` lists the replacing author in the replaced one's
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
- `action`: `attached_given` | `kept_attached` | `reused_orcid` |
  `created_orcid` | `kept_orcid` | `retracted_orcid` | `reused_name_key` |
  `created_name_key` | `kept_unverified` | `kept_ambiguous` | `retracted_name_key`;
- `attribution`: `name_derived` | `orcid` | `caller` | `operated_by_caller` |
  `confirmed` | `pending_countersign`; on `kept_ambiguous`, how this ingester
  gave the author shown;
- `asserts_claims`;
- `pending_ingested_by` (pending only), `display_name` (explicit only);
- `orcid` (matched on ORCID only) and `stored_name` (only when the ORCID's
  node carries a name that differs from `name` in more than case, spacing or
  ASCII punctuation);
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

**Step claim ids.** The answer carries `step_claim_ids`, the stored plan's step
claims: entry `i` is the claim the outcome tools attach `step_index` `i` to.
Match entries by claim, not by the order you sent. After a re-ingest they are
the existing workflow's steps, even if the submitted text differs. In a new
generation, the order an older one gave to steps they share can reorder them.

The list can be shorter than the plan. It ends at the first step whose position
cannot be established, as step resolution in the outcome tools does: a step you
cannot read, or a step after a repeated step or operation text. Two steps with
the same text are one claim, and so are two operations with the same text, and
the repeat leaves a gap in the stored order. `get_workflow_plan` lists every
step you can read, in `chain_order`.

The field is absent when `matched_existing` is true:
nothing was stored, and the matched workflow's plan is read with
`get_workflow_plan`.

**Metadata.** `source.metadata` is stored on the workflow row, except the keys
the server owns, which are dropped without an error: the submitter, and
`portability` / `portability_wfd1`, which only `set_workflow_portability`
writes. A REST ingest drops the same keys.

**Scoping.** Thesis, phase and step claims are scoped to this
`canonical_name`, so texts another workflow already uses do not conflict.
Operation atoms are shared across workflows and documents by text. Within one
workflow, do not reuse the thesis text as a phase summary (the phase text is
the summary, or the title when the summary is empty): the two would resolve
to the same claim.

**Submitter and authority.** The workflow records its submitter, the calling
agent (your own OAuth agent over HTTP, where a caller with no authenticated
principal cannot write; this server's own agent on stdio). The submitter is
provenance and grants nothing. On every transport the workflow's OWNER GROUP
controls it: a live writer (or admin) of that group may later add steps or
add a generation, and only a live ADMIN of it may delete a step or deprecate
it, whoever submitted it. Being the submitter, its operator or an agent
acting for either grants nothing.

Adding steps or a generation (never a retirement) has one more arm: over HTTP
a `claims:admin` token whose client record still grants it `claims:admin`
also passes. That is the audited admin path, recorded as a
`workflows.admin_write` security event naming the admin; `claims:admin` in the
token alone is refused. Deleting a step and deprecating the workflow are
retirements and have no admin path on any transport (operator ruling
99bf36ee).

- A re-ingest never changes the recorded submitter. A re-ingest of a
  workflow you cannot read (a group plan outside your groups) returns no
  `workflow_id`; a new generation of a lineage you cannot read is refused
  without naming it.
- Every write admitted through the owner-group arm is recorded as a
  `workflows.caller_write` security event naming the arm
  (`owner_group_writer`), the control held (`writer` or `admin`), the owner
  group, the acting agent, the submitter, the tool, the workflow and the
  token. The rows themselves are authored by the acting agent.
- A lineage with no recorded submitter (created before batch H-b) follows
  the same rule, and a new generation of it records no submitter either.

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

- By default a NEW workflow lands where a claim you submit without naming a
  visibility lands: in your default team (`set_default_group`, else your
  human's default, else the only team you write), readable by its members. If
  your default is private, or no team is implied, it is PRIVATE to your home
  group (your personal group, or your operator's for an operated agent) and
  the response's `visibility_note` says why. One difference from a claim: a
  team you write only through your operator is not used, because you could not
  edit the workflow there; it lands private with a note.
- The response names where it landed: `visibility` (`group` or `public`) and
  `owner_group_id`.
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
  re-ingest too, where they are the steps of the stored workflow;
  `reused_items` is present only when `tenancy` is given. A plan that reuses a
  claim you can read but that is private to a group you do not yourself write
  is refused and writes nothing. A step has the id derived from its text
  usually, not always: read step ids with `get_workflow_plan`, do not compute
  them.
- A plan may state a link that a reviewer rejected. The new link is in force,
  the rejected one stays rejected, and the response lists both in
  `restores_rejected_links` (`{edge_id, rejected_edge_id, source_id,
  target_id, relationship}`), as far as you can read the rejected one. The same
  list is kept as the audit event `workflows.rejected_link_restated`. A link
  that still waits for review is not listed. `improve_workflow_hierarchy`
  answers the same way.

**Embedding.** `embed=false` (default true) embeds nothing: no claim or goal
text is sent to the embedding provider.

- The opt-out is stored on the workflow row and outlives the call. A new
  generation inherits its parent's opt-out (an explicit `embed=true` does not
  clear it), and `add_step` and `evolve_step` on an opted-out workflow embed
  nothing either.
- If the opt-out cannot be recorded on the row (the calling agent may not
  update it), the ingest is refused and nothing is written.

**Authors.** Workflow authors are resolved by name only.
`source.authors[].agent_id` and `.orcid`, which the shared author schema lists
for document ingest, are refused here (invalid params, nothing written).
Each named author gets an `agent -asserts-> claim` edge onto every claim of
the workflow, with `properties.source = "workflow_attribution"`. Those are
unverified NAMES: they carry no ingest-written marker, no ingest record and
no countersign state, so no agent card counts them in `asserted_claims`, no
claim's `authored_by` lists them, and the operator ingest-marker backfill
never stamps them. The agent that called is recorded by its own `AUTHORED`
edge on each claim the call created; the card's counts do not read that
edge either.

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
- A step `delete_step` took out, put back where such a workflow had it, takes
  its old `plan_index` again.
- Every other add (an insert; an append to a workflow with a non-public
  `executes` edge, or with no integer `plan_index`) is left unindexed:
  `plan_index` is null and no index changes. Plan order follows the
  `step_follows` chain, so an inserted step is at slot i there.
  `get_workflow_plan` reports the stored order and counts the step in
  `unindexed_edges`.
- The exception: when the plan's `step_follows` pairs fork or cycle (two
  generations of one `canonical_name` sharing reordered steps) there is no
  single chain, and readers fall back to stored `plan_index` order, where an
  unindexed step is listed last. An add that the plan would then not read at the
  slot asked for, or that would move another step, is refused with nothing
  written, and the message names the step with two links. An append still works;
  so does the insert once the wrong link is withdrawn (`delete_edge`), or one of
  the steps is taken out (`delete_step`) and put back.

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

**Authority (ownership P1).** A workflow records its submitter (the calling
agent: your own OAuth agent over HTTP, where a caller with no authenticated
principal cannot write; this server's own agent on stdio). The submitter is
provenance and grants nothing.

- On every transport a live writer (or admin) of the workflow's OWNER GROUP
  may add a step, whoever submitted it. Being the submitter, its operator or
  an agent acting for either grants nothing. Anyone else is refused with
  nothing written, and the refusal names the workflow and its owner group,
  except that a workflow you cannot read is answered exactly as an unknown
  `canonical_name`.
- Over HTTP a `claims:admin` token whose client record still grants it
  `claims:admin` also passes: the audited admin path, recorded as a
  `workflows.admin_write` security event naming the admin; `claims:admin` in
  the token alone is refused. There is no admin path without a token.
- Over stdio (no token) this server's own agent is checked against the target workflow: it must read
the workflow on its own stamp (a workflow it cannot read is refused without
being named) and, for a group workflow, write that group; then the owner-group rule above
  applies.
- Every write admitted through the owner-group arm is recorded as a
  `workflows.caller_write` security event naming the arm
  (`owner_group_writer`), the control held (`writer` or `admin`), the owner
  group, the acting agent, the submitter, the transport, the tool, the
  workflow and the token (none on stdio). The rows themselves are authored
  by the acting agent.
- A workflow with no recorded submitter (created before batch H-b) follows
  the same rule.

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

**Authority (ownership P1).** Deleting a step is a retirement: on every
transport only a live ADMIN of the workflow's OWNER GROUP may do it, whoever
submitted the workflow (a plain writer of the group is refused). The recorded
submitter, its operator and an agent acting for either hold no authority, and
no token scope stands in for the membership (operator ruling 99bf36ee): a
retirement has no admin path on any transport. Anyone else is refused with
nothing written, and the refusal names the workflow and its owner group,
except that a workflow you cannot read is answered exactly as an unknown
canonical_name. The database
re-checks the same rule (`epigraph_retire_plan_members`, migration 435): a
session that is no admin of the owner group is refused there too.

**The gap.** The steps before and after the removed one are linked, so the chain
stays whole. Where the step before belongs to another team, and that team's live
plan, or another team's of the same name, runs both without that order, the link
is the step's team's to write (migration 523): the removal succeeds without it, and `gap_left_open` lists the
pair as `[before, after]`. The two are then read by their `plan_index`. It also
lists any other two steps that stood together and no longer do: an unindexed step
whose place only the removed one held.

**Over stdio.** Over stdio (no token) this server's own agent is checked against the target workflow: it must read
the workflow on its own stamp (a workflow it cannot read is refused without
being named) and, for a group workflow, write that group; then the
owner-group admin rule above applies (no admin path without a token).

**Audit.** Every write admitted through the owner-group arm is recorded as a
workflows.caller_write security event naming the arm (owner_group_writer),
the control held (admin), the owner group, the acting agent, the submitter,
the transport, the tool, the workflow and the token (the rows themselves are
authored by the acting agent).

## deprecate_workflow

Deprecates a workflow (and, with cascade, its lineage). The served
description carries the contract and the HTTP authority rule; the stdio rule
and the audit record, as the description stated them before the 2026-11-29
staging trim (backlog 52ede4f1), follow verbatim.

**Authority (ownership P1).** Deprecating is a retirement. A hierarchical
workflow is deprecated, on every transport, only by a live ADMIN of its
OWNER GROUP, whoever submitted it. A flat workflow (a claim labelled
`workflow`) is deprecated only by a live ADMIN of that claim's owner group; a
claim without the `workflow` label is refused (deprecate_workflow retires
workflows only). The recorded submitter, its operator and an agent acting for
either hold no authority, and no token scope stands in for the membership
(operator ruling 99bf36ee): a retirement has no admin path on any transport.
Every refusal writes nothing.

**Cascade.** All-or-nothing, for a flat lineage as for a hierarchical one and
as over `DELETE /api/v1/workflows/:id`: every target is checked before anything
is written, and one descendant the caller can read but does not administer
refuses the whole call. A flat refusal is coded `not_claim_admin` and its
`claim_id` is the descendant that blocks (the group that owns it, or the live
`workflows` row sharing its id, has to agree first). A flat descendant the
caller cannot read is neither retired nor named. A claim whose lineage edge was
withdrawn (`valid_to` past) is no descendant, on either transport.

**Over stdio.** Over stdio (no token) this server's own agent is checked against the target workflow: it must read
the workflow on its own stamp (a workflow it cannot read is refused without
being named) and, for a group workflow, write that group; then the
owner-group admin rule above applies (no admin path without a token).

**Audit.** Every hierarchical deprecation admitted through the owner-group
arm is recorded as a workflows.caller_write security event naming the arm
(owner_group_writer), the control held (admin), the owner group, the acting
agent, the submitter, the transport, the tool, the workflow and the token
(the rows themselves are authored by the acting agent).

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows,
history and mechanics included, without its authority paragraph: every arm
that paragraph listed besides the owner group's admin is gone, and "Authority
(ownership P1)" above is the rule.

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

Admitted writes are audited. The response lists only what changed:
deprecated_ids (workflow ids whose state changed; a re-run lists none) and
retired_claim_ids. An id that is neither a claim you can read nor a workflows
row is an error. Known limitation: a retired thesis, phase or step claim is
not revived when a later generation or add_step reuses its exact text, so that
workflow then executes a non-current claim.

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
depends on the caller: a report from a live writer (or admin) of the
workflow's owner group, or from an admin (a claims:admin token whose client
record still grants it), is stored with the workflow's own visibility,
follows it, and counts toward evaluate_workflow_promotion /
refresh_workflow_promotion (ownership P1: the team the plan belongs to
promotes it; the recorded submitter and its operator hold no standing). A
report from any other reader (its outcome_details and its step rows) is
private to the caller's own group (its operator's group for an operated
agent), readable only by that group's members, does not count, and a caller
with no such group is refused with nothing written.

**Compatibility.** `report_workflow_outcome` is the compatibility entry point
for callers that may have either `store_workflow` ids or legacy flat workflow
claim ids.

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included. Its workflow authority rules (the
submitter, operator and delegate arms) are superseded by ownership P1: the
workflow's owner group controls it ("Submitter and authority" under
ingest_workflow).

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

## narrow_claims

Narrows the caller's own claims, or takes back the caller's own share or
publicize, through the definer `epigraph_narrow_claims(claim_ids, to, reason)`
(migrations 396 and 455).

**Whose claims.** Claims the caller wrote, or that an agent the caller operates
wrote; and claims anyone wrote that the caller's own share or publicize moved,
inside the undo window and until a later share, publicize or undo replaces that
act. Only a person may narrow: an operated agent or a service is refused.

**Taking back a share or a publicize** asks for the same caller as the act
itself: a registered person, signed in as themselves. An agent client's token
that names the person, a delegated run token, a stdio session, and a person who
is not registered or whose sign-in is suspended are refused, and nothing
changes; sign in as yourself, or ask an operator to narrow the claim. Leaving
public is always such an undo. Leaving a team is one when a share, by anyone
and at any time, put the claim in that team. A claim written into the team and
never shared is not: its author takes it private as below.

**The two moves.**

- `to: "group"` takes PUBLIC claims back to their owning group. The caller
  must be a live member of that group.
- `to: "private"` takes TEAM claims back to the caller's home group. A claim
  already in the caller's own personal group is refused: it is private.

**When it is admitted.**

- When no current reader loses the claim and it is the caller's own
  (`admitted_by: no_reader_loses`, or `undo_no_reader_loses` when it had been
  shared), or
- inside the undo window (48 hours by default) of the caller's OWN
  `publicize_claims` or `share_claims_with_team` of those same claims
  (`admitted_by: undo_window`), and only while nobody outside the narrower
  audience has built on them since: a BBA, a challenge, a signed edge, a
  writer-owned row. The edges are those there when the request starts. One that
  is written while it waits for its locks does not refuse it: the claim goes
  back and the edge takes the new audience. A later request sees that edge and
  is refused. A BBA, a challenge or a writer-owned row counts whenever it lands.

Anything else is refused and nothing changes: `SHR11` when readers would lose
the claim (an operator narrows it), `SHR13` when it was built on. Leaving
public always removes readers, so it needs the undo window or an operator.
Sealed claims are refused.

**What moves.** All or nothing. Evidence, BBAs and traces narrow with the
claims; edges are narrowed, never widened. Audited as one `claim.narrowed`
security event carrying the caller's reason.

**Workflows.** With `to: "private"`, `workflow_ids` (the share's
`undo.workflow_ids`) takes back workflows the caller's own share moved, with
their claims; if one cannot go back, nothing changes. A workflow whose whole
plan goes home on the caller's own sign-in goes back without being named, when
it can. Refused once it was built on (a generation, a step or another link; one
made through a tool counts whoever made it, the caller included, because the
link does not record the person), or the workflow has a run record or an outcome report the share did not list
(`records_since`, `records_since_ids`). The response's `workflows` lists each
one, `returned` or left and why.
`unreadable_parts_left_out`, in this answer and in the share's, says whether a
generation or a plan claim stayed because the caller may not read it.
Without the person's own sign-in no row moves; `workflows` then lists the rows
whose plan claims went to another group (`refused_needs_own_sign_in`).
A public workflow stays public with either `to`, on a dry run and on the act:
`workflows` lists each one whose plan claims were taken back
(`refused_stays_public`). Everyone still reads its name, goal, run records and
outcome reports; an operator takes it back.

**Documents.** A document your publicize or share had opened together with its
claims goes back with them, its title included, unless something outside your group
relies on it. `documents` lists each, `{paper_id, outcome, why?}`: `returned`, or
`kept` with `why`:

- `still_referenced`: another public claim of the document, somebody else's
  link, ingest or merged copy, or a link with an agent that is not a credit (it does
  not say whose it is). The answer does not say which. Take back the other
  claims of the document in the same call, and it can go.
- `newer_copy`: your group has stored the same document again since.

The claims go back either way. A document that was public from the start, one that
an act merged into another group's row, and one opened before migration 570 was
applied stay, and are not listed.

**Author names.** The author records your publicize or share had made readable
with these claims are hidden again, unless something else names them to the same
readers: another public (or team) claim, a document that stays public (or the
team's), another group's work even where only that group reads it, or a link to a
person. `authors` lists each, those listed only on such a document included:
`hidden`, or `kept` with `why`:

- `still_named`: one of the things above names it. The answer does not say which,
  for it may be another group's private matter.
- `principal`: it has become a person's or an agent's record.

A name that an act opened before migration 516 was applied stays, and is not listed.

A kept name is not looked at again when what named it goes. To hide it then,
publicize the claim again and take it back; the claim is public in between.

**Dry run.** `dry_run: true` answers what the call would do, the author names it
would hide and the workflows it would return included, and changes nothing. It takes no `reason` and is refused
with one; the act needs one. (A server from before `dry_run` requires a reason, so
it refuses a dry run instead of acting.) Left out, the call acts, unlike
`publicize_claims` and `share_claims_with_team`. An unknown field is refused.
`AGM12` asks for a retry: other writes were using the author records, and nothing
was changed. `VIS04` with `data.code` `lock_conflict` asks for one too: a claim, or a
link being written to it, or its document stayed in use for 5 seconds. `publicize_claims` and
`share_claims_with_team` answer the same.

**Response.** `{dry_run, results: [{claim_id, outcome: narrowed, readers_losing,
admitted_by: no_reader_loses | undo_window |
undo_no_reader_loses}], workflows, unreadable_parts_left_out,
revisions_left_behind, documents, authors}`: `revisions_left_behind`
names saved revisions of these claims the wider audience still reads. To take a
share back whole, pass every id in its `undo.claim_ids`.

## publicize_claims

**Workflows.** Publishing the claims of a hierarchical workflow does not publish the workflow: its
row (name and goal), its links, run records and outcome reports stay in their group, and `workflows`
lists it with the outcome `refused_not_named`. To publish it too, name it in `workflow_ids`. Then
every generation becomes public with it, or the call is refused and nothing changes; the whole plan
must be public, by this call or already, private operation atoms aside. Other people's outcome
reports on it become public too, and the preview names them (`reports_by_others`,
`reports_by_others_named`). The id of who submitted it shows. Later generations, steps, run records
and outcome reports are public too, unless they are written as private. Parts of it that you cannot
read are left out, and the answer says so (`unreadable_parts_left_out`). `narrow_claims` does not
take a published workflow back; it lists the ones that stay public.

**Authors, here and in `share_claims_with_team`.** Both acts take the ingest author records of what they move along (migration 476), and both list
them, also on a dry run, as `authors: [{agent_id, outcome, why?, other_agent_id?,
display_name?, edges_opened?, identity_link_moved?}]`:

- `widened`: the new audience can now read this author record, name included.
  `display_name` is that name.
- `merged`: the audience's own record with the same ORCID, `other_agent_id`, took over its edges.
  `get_agent` with the old id answers that record, to a caller who may read both.
- `kept`: nothing changed, and `why` says what stopped it. `name_match`: the audience has a record
  of the same name and no ORCID says they are one person, so readers outside your group see no
  author on the claim. The other values are listed in
  [papers-tenancy-followup.md](../tenancy/papers-tenancy-followup.md), section 8.

`edges_opened` lists the edges at that record which somebody can read after the act and could not
before: authorships, and an affiliation once everything the organization's authors are credited on
may be read there. Every other relation keeps its readers. `identity_link_moved: true`: the merge
moved the record's link to a person along. `other_agent_id`, the edges and the link are given only
when you can read them, and work you cannot read never changes an outcome. Taking the act back with
`narrow_claims` hides a widened author again unless something else names it, such as the document
when it was published too; a merged author stays merged.

## find_agent

The mechanics behind the card fields `find_agent` describes. The description
states the rule for who is shown a PERSON by name in short; the full rule is in
the text it carried before the 2026-12-05 trim, at the end of this section.

**Matching.** Names are case-, accent- and punctuation-folded (Jean-Pierre =
jean pierre, O'Brien = OBrien). An ORCID or ROR id is matched against the
agent's own record (`agents.orcid`, `agents.ror_id`). The ORCID a document
gives for an author is kept with that authorship and is not searched: look an
ingested author up by name.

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
card, except that the id of a record merged into another one answers that
other record), created_at, and counts (authored_papers: papers it authored, not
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
  `tool`, `reason` and `retracted_at`. When either claim is sealed the act
  stands and the text of the reason is not kept: the edge carries
  `reason_withheld: "claim_sealed"` in its place, and the answer carries
  `reason_withheld`, which says so, and no `reason`.

The retracting claim is untouched, and no claim is created.

**Refusals** (nothing written): the claim names itself; an empty reason;
either claim missing or unreadable (both answered `claim <id> not found`, so
the answer is no existence oracle); the claim already retired; the claim
waiting for review (commit or reject it first; a rejected one can be
retracted); the retracting claim not current, or not committed (waiting for
review, or rejected); the retracting claim neither public nor in a group the
acting session writes (FA04). The acting session is the caller's, or on the
`claims:admin` borrow this server agent's stamp, so a borrowing caller may name
a private claim it can only read when the server agent writes its group.

**Who may.** A retraction retires the claim, so it needs scope
`claims:write` and ADMIN membership in the group that owns the retracted
claim (a writer of that group is not enough, and authorship alone is no
authority at all), or `claims:admin` for a claim the caller can read in a
group this server agent writes. A readable claim whose owner group the caller
writes but does not administer is refused with `data.error = "not_owner"`,
`data.rule = "not_claim_admin"`; one whose owner group it holds nothing in,
with `data.rule = "not_claim_writer"`. Nothing is written either way. The
HTTP twin asks the same owner-group rule and answers the same codes. A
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
`retired_at`, `provenance` when recorded, and `retired_into` (the retracting claim) only when the caller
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

**Authority.** The calling agent must hold writer or admin membership in the
group that owns the original, or that group's operator-team label grant (an
agent operated by the team's admin may write the team's labels). Authorship
alone is not write authority, and being the author's operator or delegate
grants nothing. Anyone else is refused with `data.error = "not_owner"`,
`data.rule = "not_claim_writer"` and nothing written, on every transport.
A token with a live `claims:admin` grant on its own client record may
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

## submit_ds_evidence

**A sealed claim.** `evidence_type` and `locality_tag` are stored readable, so
on a sealed claim each must be a listed value. For `evidence_type`: a key or
alias of the calibration's evidence type weights, or one of `supports`,
`corroborates`, `refutes`, `supersedes`, `derived_support`, `derived_refute`,
`derived_supersession`. For `locality_tag`: `cross`, `intra`,
`intra_methodological_overlap`, `intra_self_cite` or `unknown`. Any other value
is refused: `INVALID_REQUEST`, `data.code="claim_sealed"`, nothing written. The
call moves the claim's cached belief and not its `truth_value`, as on any claim.

**The replaced BBA.** `list_claim_bbas` (HTTP: `GET /api/v1/claims/:id/bbas`)
lists the BBAs you may read on a claim and frame with the key each one holds,
so read it before you choose a `perspective_id`. When `write_outcome` is
`replaced`, `replaced_bba` is the BBA this call overwrote, as it was stored:
key, masses, combination_method, evidence_type, locality_tag and the rest of
the row `list_claim_bbas` shows. Its `mass_function_id` is the row's id, which
now holds the new BBA. The field is omitted for any other outcome, and when
you may not read that BBA: over HTTP your token needs `claims:read`, and you
must be able to read every source the BBA was derived from. The masses are the
stored ones: where the writer applied a reliability discount, it is already in
them.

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

## mark_duplicate

**An already-retired duplicate is refused** (backlog 5f0c974a). The act marks
a CURRENT claim only. A claim that another act already retired (a supersede, a
retraction, a deprecation, a withdrawal) is refused with nothing written, also
when its own `supersedes` is empty: the claim keeps the retirement record it
has, and an un-mark cannot make a retracted claim current again. This refusal,
"already superseded" and "canonical ... is not current" are caller errors:
`INVALID_REQUEST` with `data.kind = "conflict"` and `data.retryable = false`.

**A sealed claim.** When the duplicate or the canonical is sealed the mark
stands and the text of the reason is not kept: `properties.dedup` carries
`reason_withheld: "claim_sealed"` in its place, and the answer carries
`reason_withheld`, which says so. The HTTP twin (`POST /api/v1/claims/{id}/dedup`)
and `consolidate_claims` in mode identity do the same.

**Only a committed claim can be the canonical** (backlog d24e7189). A canonical
that waits for review, or was rejected, is refused the same way, and so is a
duplicate that waits for review: commit or reject it first. A rejected claim
can be marked a duplicate of a committed one.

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
link_epistemic corroborates when one should support the other's belief). See
docs/conventions/duplicates-and-index-hygiene.md.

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
which stay on it: an agent's authorship of it (AUTHORED, CORROBORATED or
asserts from an agent), a supersede act edge, retracted edges, lineage (supersedes, in any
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

## recall_with_context

**`space`.** The embedding space searched; see `embedding-spaces.md`, "What the
readers accept today", which also covers `recall`, `list_themes`, `get_theme`
and `find_workflow`. Omitting it changes nothing.

**`viewer_lens`.** As on [recall](#recall): `true` adds your own fold to each
hit as `lensed_belief`. A paragraph hit that was decomposed into atoms is a
compound and has none; the atoms listed under it carry no lens either. This
response's `degraded` does not name a lens, so one that could not be computed
is an absent field too.

**Candidate coverage.** `n_total_candidates` counts the well-matched
candidates before the cut to `limit`: embedded claims you can read, inside
`paper_doi_filter` and `since`, with similarity >= 0.40. `coverage_rate` is the
share of them this response returns (0.0-1.0; 1.0 when there are none), and
`candidate_pool_saturated=true` means the true total may be higher.

- The count is dense only. `recall` also counts lexical matches; this tool has
  no lexical leg, so a text-only match can never be returned and is not
  counted. The two tools' numbers for one query are not comparable.
- The pool is the 50 nearest claims, or the `rerank` pool when that is larger.
  It is saturated when it is full and every row clears 0.40, or when the
  search's exact retry timed out. Rows past the retrieved set are only
  counted: they do not change the hits, `below_confidence_floor` or
  `insufficient_confidence`.
- When `candidate_pool_saturated=true`, `coverage_rate` is only an upper bound:
  the total is a lower bound, so the true share may be smaller, and 1.0 does
  not mean everything was returned; `recall`'s rate reads the same way. A
  search that found nothing because its exact retry timed out reports 0
  candidates, a rate of 1.0 and `candidate_pool_saturated=true`: it is
  unfinished, not proof that nothing matches. An empty search that did finish
  reports `false`.
- A low `coverage_rate` means well-matched candidates were left out: by
  `limit` (raise it, up to 50), or by `min_truth`, `exclude_contested` or
  `diversity_radius` (raising `limit` does not bring those back). A hit that
  `graph_expansion_depth` brought in from outside the pool does not count
  toward it.
- All three fields are absent with `diverse=true`, whose candidates come from
  themes, including when it falls back to the flat search. `claim_context`
  does not return them.

**Review state.** A hit, and each section, atom, sibling and neighbor
paragraph given with it, carries `candidate_state` (`candidate` or `rejected`)
while it is not committed; a committed claim has no such field. `corroborates`
and `epistemic_edges` hold committed claims only. When that read fails the page
is served without the marks and `degraded` lists `candidate_state`.
`claim_context` returns the same marks.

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

## improve_workflow_hierarchy

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included. Its workflow authority rules (the
submitter, operator and delegate arms) are superseded by ownership P1: the
workflow's owner group controls it ("Submitter and authority" under
ingest_workflow).

Create a generation-incremented hierarchical variant of an existing workflow.
Looks up parent by canonical_name, finds its latest generation, and ingests
the new extraction with generation = parent + 1 and parent_canonical_name
linked. Same-lineage improvement only: the new variant's canonical_name and
parent_canonical_name are both set to the tool's `parent_canonical_name`
param; cross-lineage variants are not supported. The new generation keeps the
lineage's visibility: a public lineage stays public (in its group when you
write it, else in your own group), a group lineage stays in its group, which
you must write.

The response names where the new generation landed, `visibility` (`group` or
`public`) and `owner_group_id`, and lists in `restores_rejected_links` the
links of the new plan that a reviewer had rejected, as `ingest_workflow` does.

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

## get_claim

**open_challenge_count.** How many open challenges (`pending` or
`under_review`) the claim carries that you may read: the open rows
`list_challenges` returns to you. Always present, 0 when there is none. A
challenge you may not read is not counted, so 0 does not say that nobody
objects. An open challenge is an objection nobody has settled yet, so it
changes no belief and no `classification`.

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

## evolve_step

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included. Its workflow authority rules (the
submitter, operator and delegate arms) are superseded by ownership P1: the
workflow's owner group controls it ("Submitter and authority" under
ingest_workflow).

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
add_step needs over its own: its recorded submitter, the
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

## store_workflow

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included. Its workflow authority rules (the
submitter, operator and delegate arms, and the claims:admin arm over deleting
steps) are superseded by ownership P1 and operator ruling 99bf36ee: the
workflow's owner group controls it, and only its live ADMIN takes a step out
("Submitter and authority" under ingest_workflow).

Store a new workflow with ordered steps and prerequisites. Returns a
workflow_id from the hierarchical `workflows` table — NOT a claim id, so
`get_claim` on it 404s. Retrieve it with `find_workflow` (which searches both
stores) or `find_workflow_hierarchical`. Use `report_workflow_outcome` with
the returned id to record execution results. All-or-nothing: on any error
nothing is written. The steps are filed under a phase titled 'Body'; its rows
(and the step rows) are scoped to this workflow, so phase and step texts
shared with other workflows do not conflict.

VISIBILITY: by default the new workflow is PRIVATE to its owner group (the
team your claims default to when they name no visibility, else your home group,
and then `visibility_note` says why; see `ingest_workflow`); pass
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

## update_with_evidence

**A sealed claim.** The evidence of a sealed claim is given without text: send
`evidence_type`, `supports`, `strength` and a `submission_id`, and leave out
`evidence_data`, `source_url` and `labels`. The claim's `truth_value` and cached
belief then move by the same numbers as on a claim that is not sealed, for the
same callers: a writer of the group that owns the claim, or an agent whose
operator writes it, and under armed agent scopes only with `evidence_write` and
`edge_write` there. `truth_value` needs `claims:write` as well, as everywhere.

- A call that carries any of the three text fields answers `INVALID_REQUEST`
  with `data.kind="conflict"` and `data.code="EVS01"`, names the fields to leave
  out, and writes nothing. To keep the text with the claim, unseal it, add the
  evidence, and seal it again.
- No evidence row is written: `evidence_id` is `null`, and the evidence is the
  BBA `mass_function_id`. `evidence_type` is checked against its fixed list and
  not stored.
- There is no text to recognise a repeat by, so `submission_id` is required: a
  random UUID you choose for this submission. A retry reuses it and a new
  observation takes a new one. The same agent sending the same id to the same
  claim again, with whatever numbers, is refused like a repeated
  `evidence_data` on an open claim: `INVALID_PARAMS`,
  `data.error="duplicate_evidence"`,
  `data.rule="submission_id_already_recorded"`, with the first call's
  `mass_function_id`, and nothing is written. Of two such calls at the same
  moment one counts. An id whose BBA was retracted stays used. Only a hash of
  claim, agent and id is stored. A call without one, or with one that is not a
  UUID, is `INVALID_PARAMS` and writes nothing. On a claim that is not sealed the
  field is ignored.
- A retry can count twice if the claim was sealed or unsealed between the two
  calls: an open claim knows a repeat by its `evidence_data`, a sealed one by
  its `submission_id`. If the answer to a call was lost and its retry is refused
  with `EVS01` or with "evidence_data is required", look at the claim first
  (`list_claim_bbas`) and send it again only if the first call is not there.
- Undo a submission with `retract_bba` on its `mass_function_id`; the reason
  given there is stored readable.
- On a claim that is not sealed `evidence_data` is required, and a call without
  it (or with a blank one) is `INVALID_PARAMS`.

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

LABELS take update_labels' ownership rule on every transport: a call that
carries labels needs writer or admin membership in the group that owns the
claim, or that group's operator-team label grant, or (HTTP) claims:admin. So a
writer of the owning group labels a colleague's claim, and an author outside
that group is refused (`data.error = "not_owner"`,
`data.rule = "not_claim_writer"`) with nothing written. The calling agent is
your own OAuth agent over HTTP and this server's own agent on stdio.

A group-private claim you cannot read is reported as not found; one you can
read but not write is refused. If the claim's owner later makes it non-public,
rows you attached become the claim owner's (owner and visibility follow the
claim). LIMITATION: the claim's cached belief combines every stored BBA as an
independent source, so many submissions from ONE writer weigh as many sources;
the cache is attributed per write and recomputable, and truth_value is never
moved by a non-owner.

**Repeated evidence.** An `evidence_data` the claim already holds is refused
with INVALID_PARAMS, `data.error = "duplicate_evidence"`,
`data.rule = "evidence_data_already_on_claim"`, `data.claim_id` and
`retryable = false`; nothing is written. `report_workflow_outcome` answers the
same for a flat workflow claim whose identical outcome is already recorded.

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

**Refused sources.** For merge and abstract, a source that is not current
answers `INVALID_REQUEST` with `data.kind="conflict"`, as does a merge of a
source that already supersedes a claim. A merge of a sealed source answers the
same with `data.code="SEAL01"`: a sealed claim is superseded only by an
encrypted successor, and the merged claim is stored in plaintext. Nothing is
written. `mode=abstract` retires no source, but states it in plaintext, so a
sealed source answers it with `data.code="claim_sealed"`. In every
mode a source that waits for review, or was rejected in review, answers with
`data.kind="conflict"` and its id, and nothing is written: decide the waiting
one first, or leave the rejected one out.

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

**viewer_lens.** `true` adds `lensed_belief` (`kind: "viewer"`) to each claim
hit: that claim's belief folded on read from every input you may read, as
[get_claim](#get_claim) with `viewer_lens` serves it. It can differ from
`belief_score`, which folds only what every reader of the claim may read, so
two callers can be served different values for one hit.

- It annotates only. The hits, their order, `belief_score` and the
  `min_truth` gate are those of the same call without the flag, and nothing
  is stored.
- The field is absent on a compound claim, a claim with no input you may
  read, and a workflow hit: there is nothing to fold.
- It is refused beside `frame_id` or `perspective_id`.
- `POST /api/v1/recall` takes the same parameter.

**open_challenge_count.** On a claim hit, how many open challenges it carries
that you may read, as on [get_claim](#get_claim). Omitted when there is none
and on workflow hits. It is counted after every filter and is separate from
`dispute_count`: it does not set `is_contested`, so `exclude_contested`,
`epistemic_partition` and the ranking ignore it.

**degraded.** Present only when an optional read of the page failed; it names
each one, and the rest of the page was read as usual (backlog d6d73a05). A
failure of any other read fails the call.

- `theme_leg`: the page is the similarity page (`route_used` says so).
- `succession`: hits were not moved below their `shifted_to` successors.
- `belief`: `belief_score` and the `min_truth` gate used `truth_value`.
- `lens`: `lensed_belief` is null or absent on at least one hit whose lens could
  not be computed. A hit with nothing for `viewer_lens` to fold is not a
  failure and is not reported.
- `dispute`: no hit carries a dispute annotation, so `exclude_contested`
  dropped nothing and no hit is grouped as contested.
- `diversity`: `diversity_radius` was not applied.
- `open_challenges`: no hit carries `open_challenge_count`, whether or not a
  challenge is open on it.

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

## link_hierarchical

**A sealed claim at an end.** The link is stored, and of its `properties` only
listed keys (`epigraph_db::SEALED_LINK_PROPERTIES`) with a number, a boolean or
an id. When something was dropped the stored link carries
`properties_withheld: "claim_sealed"`, and the answer a `properties_withheld`
note. The same holds for `link_epistemic`, `batch_link_epistemic` (on the row),
`stage_candidate_edge`, `link_alternative` (whose `rationale` is dropped) and
`patch_edge`, which returns the stored properties. A `patch_edge` may also set a
key the link already has to `null`, which blanks what was written there before the
seal.

**Before the 2026-12-05 trim.** The served description now carries the
contract; the text it carried before that trim (backlog 12244c11) follows
verbatim, history and mechanics included. Its workflow authority rules (the
submitter, operator and delegate arms) are superseded by ownership P1: the
workflow's owner group controls it ("Submitter and authority" under
ingest_workflow). So is its executes adoption rule (a step "that the caller
or the workflow's submitter wrote"): a step outside the plan's lineage is
adopted only by a live writer of the step claim's owner group.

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

**The same counts beside a step list.** `find_workflow` (hierarchical results)
and `find_workflow_hierarchical` with `resolve_to_latest=true` (and its REST
twin) list the level-2 steps the caller can read, numbered as listed. Each such
list comes with `plan_gaps`: `hidden_count`, `plan_index_gaps` and
`retracted_edges`, equal to this read's for the same caller. They count plan
items at every level, so a gap may be a phase or an operation, and a removed
step's index is a gap that `retracted_edges` explains. They give no position
and no id. All zero does not prove the list complete, for the reason
`digest_echo` does not: an item missing from the end of the plan, or an
unindexed one whose edge the caller cannot see, raises no count. `plan_gaps` is
absent where this read answers not found.

**A plan with no `plan_index` at all.** When no `executes` edge the caller sees
carries a `plan_index` (a workflow stored without them) and at least one live
target is readable, `items` is empty, every live readable edge is counted in
`unindexed_edges` and `digest_echo` is null. The
body then has one more field, `reconstructed`: an order read from the plan's
own structure edges. `phase_follows` orders the phases, `step_follows` the
steps of a phase, and `decomposes_to` puts steps under phases and operations
under steps. `evolve_step` moves a step's `decomposes_to` edges onto its new
version; they are read as the frozen step's when the caller can read every
version up to that one, and the item keeps the frozen text with
`heads_diverged` set. `delete_step` retires a step but not its operations'
`executes` edges: an operation whose only steps are retired is left out of the
reading (it still counts in `unindexed_edges`). Candidate and rejected edges
are not read. A plan with even one indexed edge has no such field.

A retracted `phase_follows` or `step_follows` pair never orders anything, but
one that says the opposite of the derived order makes the plan unresolved
(`retracted_order_contradicts`): the generations of one `canonical_name` share
their steps, so what is left after a retraction can be another generation's
order. A wrong pair that was retracted on purpose reads the same.

| Field | Meaning |
|---|---|
| `resolved` | the edges give the phases, and the steps of each phase, exactly one order |
| `items` | when resolved, depth first: thesis, phase, its steps, each step's operations. The fields of a plan item, with `parent_claim_ids` and `order_established` and without `plan_index` |
| `unordered_operations` | operations with `order_established: false`: no edge records the order of one step's operations, so siblings are listed in id order, which means nothing; an operation under several steps is listed once. A sibling whose edge the caller cannot see is not counted, so `true` is not proof that the operation is alone |
| `unresolved_reasons` | when not resolved, why; `items` is then empty |

The reasons are `hidden_items` (a counted target the caller cannot read; given
alone), `repeated_claim`, `level_unknown`, `level_mismatch`, `several_theses`,
`no_phase`, `missing_parent`, `several_parents`, `phase_order_not_unique`,
`step_order_not_unique`, `step_order_contradicts_phases` and
`retracted_order_contradicts`. They never name a claim. They describe the items
the caller can read, so another reader of the same plan can get another answer.

Two limits come from claims and edges being shared or incomplete:

- `parent_claim_ids` can name a step that only another generation put the
  operation under, when both generations execute both claims.
- A step that `add_step` appends to a plan of several phases goes under the
  plan's first phase but is chained after the last step, so the reading usually gives
  `step_order_not_unique` and `step_order_contradicts_phases`.

A reconstructed order is not the frozen plan. It has no digest to pin, and it
does not prove the plan complete: an item whose edge the caller cannot see is
not counted, and can be missing from a resolved order. What reads a digest
treats the plan as one without a digest:

- `start_workflow_run` starts a run with `wfd1` null. The run locks the
  generation, not a plan digest, and `report_hierarchical_outcome` accepts a
  report under it. A portability marker does not count for it.
- `set_workflow_portability` refuses to mark it.
- An outcome report's `step_index` is the position in `chain_order`, as for any
  plan, never the position in `reconstructed`. The two can differ: for example
  `chain_order` has no edge that orders the steps of two phases, and falls back
  to creation order there, which means nothing for steps written together. Count
  steps in `chain_order` when you report.

**When its writer has left the team.** A generation belongs to its owner group,
not to the member who wrote it. After that member's membership ends, the
generation reads the same to the group (plan, digest and authors), and
`start_workflow_run` still locks it, by id or as the live head, so it goes on
serving as the fallback when a newer generation is withdrawn. If a generation
should stop working because of who wrote it, an admin of the owner group
retires it with `deprecate_workflow`.

## set_workflow_portability

Marks one hierarchical workflow generation as portable or host-bound, so an
agent harness outside the host product finds only the workflows it can run
(backlog 893cb6d6).

**The marker.** It is stored in the `workflows` row's `metadata` under
`portability`:

| Stored value | Meaning |
|---|---|
| `"portable"` | the owning team says the generation runs in any agent harness: its steps name no host container path, chat tool or host-only tool |
| `"host:<name>"` | it needs host `<name>` (1-64 lowercase letters, digits, `.`, `_` or `-`) |
| absent, or any other value | unmarked: host-bound |

`portability: null` clears the marker (and its digest). This tool is the only
writer of the two keys: every workflow ingest, over MCP and REST, silently
drops `portability` and `portability_wfd1` from the metadata its caller
supplies. To publish a portable workflow, ingest it, then mark it. A new
generation does not inherit its parent's marker, which was set on the
parent's plan, so it is host-bound until it is marked itself.

**Bound to the plan.** A generation's plan can change in place after it is
marked: `add_step` and `delete_step` edit the head generation's `executes`
edges, and a supersede, dedup or merge cascade can re-point one onto another
claim. Whoever makes that edit may not be able to clear the marker (the
UPDATE is owner-scoped), so the marker is bound to the plan instead. The
setter stores, beside it, the `wfd1` digest of the frozen plan as the caller
reads it (`portability_wfd1`, as `get_workflow_plan`'s `digest_echo`
computes it), and refuses to mark a plan that has no digest (an item the
caller cannot read, an unindexed or retracted `executes` edge, a `plan_index`
gap or duplicate). `start_workflow_run` counts the marker only while the plan
it locks has that digest; otherwise the generation is unmarked (host-bound)
there until its owning team marks it again. A marker stored without a digest
is likewise unmarked for a run.

**The filter.** `find_workflow`, `find_workflow_hierarchical`,
`list_workflows` and `start_workflow_run` take an optional `portability`
filter, and every reader applies the same rule (in SQL
`workflow_portability::portability_predicate`, in Rust
`PortabilityFilter::admits`):

- `"portable"`: rows stored as exactly `"portable"`.
- `"host:<name>"`: rows stored as exactly that text.
- `"host-bound"`: every row NOT stored as `"portable"`, unmarked rows included.

The tools apply it as follows:

- A flat workflow claim has no marker, so it is host-bound. `"portable"` and
  `"host:<name>"` skip the flat legs of `find_workflow` and `list_workflows`.
- `find_workflow_hierarchical` filters the matched rows in SQL, before the
  limit. With `resolve_to_latest` it reads the true lineage head first, then
  drops a head the filter does not admit, so the rows it keeps still say
  whether they are the head.
- `list_workflows` tests each lineage on its live generation (the one
  `start_workflow_run` locks by `canonical_name`), or on the head when no
  generation is live.
- `start_workflow_run` refuses, writing nothing, when the generation it would
  lock does not pass. By `canonical_name` it tests the live head and never
  substitutes an older generation. It tests the marker that counts for the
  plan it locks (above), so it is the authoritative check.
- The finders (`find_workflow`, `find_workflow_hierarchical`,
  `list_workflows`) test the stored marker text alone: SQL cannot compute
  `wfd1`. A finder can therefore list a generation whose plan changed after it
  was marked; `start_workflow_run` then refuses it under `"portable"`.

**REST.** The filter and the digest check are features of the MCP tools, by
design. The REST finders (`GET /api/v1/workflows`,
`GET /api/v1/workflows/search`, `GET /api/v1/workflows/hierarchical/search`)
take no portability filter. The marker a REST read returns
(`metadata.portability` from the hierarchical search, `properties.portability`
from `GET /api/v1/workflows/{id}`) is the raw stored text, not a guarantee
that the plan runs in any harness: it is not checked against the plan. Use
`start_workflow_run` with `portability: "portable"` for that.

**Who may set it.** The owning team. The caller must pass the workflow
authority gate every workflow edit passes (`require_workflow_authority`) and
hold a live writer or admin membership of the row's owner group, which the
tool checks itself after the gate. The UPDATE, and the locking read of the
value it replaces, are owner-scoped as well by migration 237's
`workflows_update_owner`. A caller the gate admits
on another arm (the submitter, its operator or delegate) who does not write
that group is refused with nothing written. The admin arm is reached only
after the owner-group-writer arm has failed, so an admin it admits never
writes the owner group and is always refused: a marker is never set through
the admin arm. A workflow the caller cannot read is answered as not found.
Every write that lands records its arm and the before and after markers and
digests on the same transaction (`workflows.caller_write`).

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

## submit_claim

Submits one claim with its evidence.

**Novelty gate.** A novelty-gate hit corroborates the existing claim (an
evidence row, its BBA and a CORROBORATED edge), or inserts the caller's own
claim when it may not attach; the outcomes and the MCP-only transport rule
are on the module doc of `crates/epigraph-mcp/src/tools/novelty_gate.rs`.
The pre-trim text below says such a hit writes nothing, which is stale.
After an attach, `truth_value` and `content_hash` are null when the write
succeeded but reading the existing claim back failed: the evidence is
recorded, so do not retry.

**Re-assertions are CORROBORATED (ownership spec P4).** Only the creating
submission writes `AUTHORED`. A content-hash resubmit of the caller's own
claim and a novelty-gate attach each write one `CORROBORATED` edge from the
caller (`was_created: false`; an attach also `corroboration: true` and its
`distance`), carrying the gate's `novelty_band`. No generic edge writer or
ingest may write `CORROBORATED` (refusal `COR01`), and the edge moves no
belief. `batch_submit_claims` entries behave the same way.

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

## memorize

Quick-stores a memory as a testimonial claim.

**Novelty gate.** A novelty-gate hit corroborates the existing claim (an
evidence row, its BBA and a CORROBORATED edge), or inserts the caller's own
claim when it may not attach; the outcomes and the MCP-only transport rule
are on the module doc of `crates/epigraph-mcp/src/tools/novelty_gate.rs`.
The pre-trim text below says such a hit writes nothing, which is stale.
After an attach, `truth_value` is null when the write succeeded but reading
the existing claim back failed: the evidence is recorded, so do not retry.

**Re-assertions are CORROBORATED (ownership spec P4).** Only the creating
submission writes `AUTHORED`. A content-hash resubmit of the caller's own
claim and a novelty-gate attach each write one `CORROBORATED` edge from the
caller (`was_created: false`; an attach also `corroboration: true` and its
`distance`), carrying the gate's `novelty_band`. No generic edge writer or
ingest may write `CORROBORATED` (refusal `COR01`), and the edge moves no
belief. `batch_submit_claims` entries behave the same way.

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
| `include_retired` | default false: a retired link (`edges.valid_to` reached) is not followed. True: it is, and the claim it leads from lists the parent in `retired_parent_ids` as well | default false, as for the bundle. True: such an edge carries `retired: true` |
| `max_nodes`, `max_content_chars`, `max_output_chars` | applied | ignored; the chain walk has its own 500-node cap and returns full claim content |

**Record ids in the bundle.** The bundle is JSON-LD with an inline `@context`,
so nothing has to be fetched to read it. `claim:<uuid>`, `evidence:<uuid>` and
`trace:<uuid>` expand to `<EPIGRAPH_PUBLIC_BASE_URL>/r/<kind>/<uuid>`; on a
server with no public base URL they expand to `urn:uuid:<uuid>`. The HTTP API
answers `GET /r/<kind>/<uuid>` (authenticated) with a redirect to the record's
read route for `claim`, `agent`, `evidence`, `edge`, `paper`, `run` (an
experiment) and `analysis`. A `trace` address is an identifier only: no route
reads one by id, so it is 404. `?v=<content_hash>` pins a claim's address to
one content: it keeps resolving after the claim is superseded, and its answer
then names the successor in a `Link` header (`rel="successor-version"`) to a
caller who may read it. The successor is read from the claim's typed retirement
record, so a claim superseded without one is answered with no `Link`. Sealing a
claim replaces its content hash, so a pin taken before is 404 while the claim
is sealed. A pin that does not match is 404, like an unknown id. A request for `text/html` goes
to the record's Explorer page where the server is configured with one
(`EPIGRAPH_EXPLORER_BASE_URL`); one that accepts neither JSON nor that page,
JSON-LD included, is 406.

The chain shape is the derivation walk the `get_provenance_chain` tool served,
with the same output. Cycles are reported in `cycles`, not raised as errors,
and superseded ancestors are included with `is_current: false`.

**`get_provenance_chain` (deprecated alias).** It keeps its own parameters
(`claim_id`, `max_depth` default 4 clamped to 1..=8, `relationships`,
`include_retired`) and returns the chain shape plus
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
it back with `committed: false`. Edges, mass functions, belief caches,
`edge.added` events and `provenance_log` rows are not written. Like every call, the dispatch's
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
at the old. THE NEW CLAIM IS CREDITED TO ITS WRITER (agent_id = the calling
agent; on a claims:admin borrow the caller, never this server's agent) and
stays in the old claim's owner group; the old claim keeps its author. NEW
CLAIM INHERITS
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
repair. The support that moves to the new claim counts on it from then on,
worked out from what each supporter believes when the cascade runs. What a
supporter was given by the old claim is not given back to the new one: a
supporter the old claim supports directly counts without that part, and one it
supports by way of other claims is not counted, and is listed in
belief_cascade.support_left_out. A link that contradicts or refutes the old
claim stays with it; contradictions_left is how many of those you can read.
Use mark_duplicate to mark a duplicate WITHOUT
creating a new claim.

**`cause`** says why in one word: `correction` (the old claim was wrong),
`update` (it was right, and what it describes changed) or `restatement` (the
same, reworded). Any other value is refused with nothing written. It is
optional and has no default: a call without it is recorded as naming no cause,
never as a correction. It is recorded only: the act, its edges, its cascade and
every belief are the same whichever is given, or none. The HTTP twin,
`POST /api/v1/claims/{id}/supersede`, takes the same optional field.

**What it records.** On the old claim: `retired_kind = 'revision'`,
`retired_into` = the new claim, `retired_by`, `retired_at`, `retired_cause`
(NULL when no cause was given), and, stamped by the database, `retired_provenance = 'live'` and
`retired_on_behalf_of` = the operator the caller acts for by a live operator
link, if any. On the `supersedes` edge, new claim -> old claim: `reason` as
written, and the cause, when given, as `kind`. An edge is answered only to a reader of both
its ends, so neither the reason nor the new claim's id reaches a reader of the
old claim alone.

**Reading it back.** `get_claim` on the old claim returns `is_current = false`
and a `retirement` object: `kind`, `retired_at`, `retired_into` only when the
caller may read that claim, and, when recorded, `cause` and `provenance`
(`live`, or `backfilled` for a record typed after the act). When the act named
no cause, `cause` is absent and `cause_not_given` is `true`; this holds for
every revision recorded `live`, so also for one by `evolve_step` or the
operator's `custodial-supersede`, which take a written reason and no `cause`.
When both are absent the cause is unknown: the claim was retired before causes
were recorded, its record was typed afterwards, or its kind is not `revision`.
`get_claim` does not answer who retired the claim or for whom.

**A borrow this server's agent cannot use.** A `claims:admin` caller that does
not write the claim's group acts as this server's agent. When the database
refuses that agent's write to the group too, the call answers
`INVALID_REQUEST` with `data.error="borrow_server_cannot_write_group"`,
`claim_id`, `owner_group_id` and `retryable: false`, and nothing is written.
Supersede the claim as an agent that writes the group, or through the
operator's audited `custodial-supersede` on the maintenance connection.

**A sealed claim.** A sealed claim is superseded only by an encrypted
successor, and this tool stores its replacement in plaintext, so it answers
`INVALID_REQUEST` with `data.kind="conflict"` and `data.code="SEAL01"`, and
nothing is written. Unseal the claim first. `evolve_step` with `supersedes`
and `consolidate_claims` with `mode=merge` answer a sealed claim the same way;
`evolve_step` with `revises` and `mode=abstract` with
`data.code="claim_sealed"`.

A sealed claim is not edited in place either: `patch_claim` with labels or
properties, `update_labels`, `resolve_backlog_item` and
`refresh_workflow_promotion` answer it the same way with
`data.code="claim_sealed"`.

`update_with_evidence` on a sealed claim takes evidence without text and moves
its `truth_value`; see [update_with_evidence](#update_with_evidence).

**A claim that is not committed.** A claim that waits for review, or was
rejected in review, is not superseded: `INVALID_REQUEST` with
`data.kind="conflict"`, naming the claim, and nothing is written. Commit or
reject the waiting one first; in place of a rejected one submit a claim of its
own. `evolve_step` with `supersedes` answers the same way.

`dependents` is computed on every path, whether the cascade was applied or
deferred. Each entry carries `claim_id`, `edge_id`, `relationship`, `role`
(a compound's cached belief folds its own BBAs), `truth_value` and the cached
`belief`, `plausibility` and `pignistic_prob`.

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
internal, code the refusal code or null). An entry the database stopped over a
lock has code 'lock_conflict' and also carries retryable: true: nothing of it
was written, and that entry alone can be sent again. An entry that repeats an
earlier entry of the same batch, or an existing claim, is reported with deduplicated
rather than as a new insert; its inputs_applied / inputs_discarded name only
fields the entry supplied, so an omitted (defaulted) methodology or
confidence appears in neither. A refused entry (an unknown methodology or
evidence_type, a bad label, a refused write) writes nothing, and the other
entries still land. When every entry is refused, the result is also marked
isError (a tool result, not a JSON-RPC error) and carries the same body; with
at least one entry written it is not. An exact replay of a batch that already
landed (a client that timed out and sent it again) is such a case: every
entry's evidence_data is already on its claim, so nothing is written, and each
error entry also carries refusal: 'duplicate_evidence' and the claim_id of the
claim that holds it. Read those as "already recorded", not as a failure. If an operator has revoked the personal-group membership
of the calling agent (your own OAuth agent over HTTP, where a caller with no
authenticated principal cannot write; this server's own agent on stdio), or
(HTTP) the caller's agent has no live writable membership at all, every
entry is refused that way. The membership is never restored or created; that
is an operator action.

## backfill_embeddings

**Before the 2026-12-14 trim.** The 2026-12-14 trim (backlog a4fd4332)
shortened the served description; its usage detail is back in the
description (backlog 979ff4dd), which leaves out only the decision label and
an aside naming an internal policy document. The text the description
carried before that trim follows verbatim.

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

## link_alternative

**Before the 2026-12-14 trim.** The 2026-12-14 trim (backlog a4fd4332)
shortened the served description; its usage detail is back in the
description (backlog 979ff4dd), which leaves out only the migration number.
The text the description carried before that trim follows verbatim.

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

## patch_edge

**Who may patch.** The edge's owner: the calling agent must write the group
that owns it (`not_owner` when the caller reads the edge but does not write
its group; "not found" when it cannot read it). The older text below says the
patch also asks for ownership of the edge's source claim, or `claims:admin`;
the edge-owner rule (migrations 117 and 120) replaced that check, and the
served description no longer says it.

An `executes` edge from a workflow is the plan's, not the edge owner's, because
rewriting or withdrawing it changes the plan's membership. The same rule covers
`delete_edge` and `PATCH` / `DELETE /api/v1/edges/:id`:

* a public edge of a public workflow is refused to everyone (`WEX01`): the
  step is taken out with `delete_step`;
* any other (a group-private workflow, or a public one whose step was
  restricted into a group) needs a live admin of the workflow row's owner
  group (`WEX02`), whichever group owns the edge. No token scope replaces it;
* a workflow the caller cannot read answers "not found", as an edge it cannot
  see does.

**Scope.** `edges:write` over HTTP. Closing an edge with a workflow at either
end (`patch_edge` or `PATCH /api/v1/edges/:id` with `valid_to`, and `DELETE
/api/v1/edges/:id`) needs `claims:write` as well, as `link_hierarchical` and
`link_alternative` ask for such an edge. A patch of properties alone does not.
`delete_edge` needs `claims:admin`.

**Before the 2026-12-14 trim.** The 2026-12-14 trim (backlog a4fd4332)
shortened the served description; its usage detail is back in the
description (backlog 979ff4dd), which leaves out only how a mislabelled edge
was handled before this tool existed. The text the description carried
before that trim follows verbatim.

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

## recompute_beliefs

**Before the 2026-12-14 trim.** The 2026-12-14 trim (backlog a4fd4332)
shortened the served description; its usage detail is back in the
description (backlog 979ff4dd), which leaves out only the decision label.
The text the description carried before that trim follows verbatim.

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

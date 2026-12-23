# Change proposals: asking the owning team to change its claims, edges or workflows

**Status:** proposed

Design only: nothing here is built. Backlog ec700291. Written against `origin/main` at
`3bf12eaa1` (migrations through 438). Code is cited as `path::function`.

Each statement that carries a decision is tagged:

* **[ruled]**: an operator ruling, cited by the first eight characters of its claim id.
* **[tree]**: what the code or schema does at the commit above.
* **[recommended]**: this document's proposal. It is not decided.
* **[open Qn]**: undecided, with its options in section 10.

## 0. Summary

A team owns its claims, edges and workflows. Someone outside the team who sees a mistake in
one has no way to hand the team a ready-made fix: the write is refused. This document designs
that missing step, the equivalent of a pull request: an outsider opens a **proposal** holding
an exact change, the owning team reviews it, and on approval the change is applied as the
team's own.

The recommended shape:

* A proposal is a **stored diff**, not a set of pending claims and edges. It changes nothing in
  the graph until it is merged, so it moves no belief.
* Approving takes **the same authority as making the change directly**: a writer of the owning
  group for an edit, an admin for a retirement.
* Merging runs **the existing write paths, as the approver**, in one transaction, after
  checking that the target has not changed since the proposal was made. Those paths need a refactor
  first (section 5.1).
* The team owns the result. The proposer is credited, which needs one narrow change to an
  existing database rule (section 5.2).

**Not covered here:**

* What anyone may do to public claims in general. That is a public edits policy, which does not
  exist yet (section 9).
* Changes of visibility or ownership: share, publicize, re-own. They keep their own acts and
  authority rules (`docs/tenancy/share-with-team.md`).
* Adding a brand-new claim to another team's group **[open Q12]**.

## 1. What already holds

### 1.1 Rulings this design rests on

| Ruling | What it settles |
|---|---|
| e434cc31, d4030ead | A team owns its claims. Control follows the owner group, never authorship. The writer of a claim is its author and gets the credit. |
| 9d35d59c | Retiring or withdrawing a claim or workflow needs a live admin of the owner group. Superseding, deduplicating, evolving a step and other edits need a live writer. |
| 26a16b6a, 99bf36ee | Removing a workflow step counts as a retirement, and no token scope stands in for the admin membership. |
| 7f5b905a | An edge with a workflow end belongs to the group that owns its source end. In the tree since migration 413. |
| 88a74b48 | An edge between two public claims belongs to the group that owns its **source claim**. **Not built.** |
| 99796fb2 | Design this flow after the five ownership questions are ruled, "on the same pattern". It settles no detail of the design. |

The pattern is described in the decision brief behind 99796fb2, not in the ruling: a pending
row, a person decides, the change is applied on approval, and a team-owned record claim keeps
the audit trail. Where an option below departs from that, section 10 says so (Q1, Q10).

The five ownership questions are ruled: 88a74b48 (edges between public claims), a4bd1bf1
(public workflows go to a team by lineage), f42e66d9 (legacy seed rows go to a team), 2fdd301f
(some service agents default to a team) and 4cc6faf5 (one account's default is measured before
it is set). Some of them move existing rows to new owners. A proposal therefore looks up the
target's owner **when it is decided**, and never trusts the owner recorded when it was opened.

### 1.2 Which changes need a proposal

"Outsider" means a caller who can read the target but does not write its owner group.

| Outsider's change | Today [tree] | Once 88a74b48 is built | Needs a proposal? |
|---|---|---|---|
| Reword a claim (supersede it) | refused, `not_claim_writer` | same | yes |
| Add or remove a claim's labels | refused, `not_claim_writer` | same | yes |
| Retract a claim | refused, `not_claim_admin` | same | yes |
| Add an edge **from** the team's public claim to another public claim | allowed; the edge belongs to the writer's personal group (migration 120) | refused: the edge would belong to the team | yes, once built |
| Add an edge **from** the outsider's own public claim to the team's public claim | allowed | allowed: the source claim's group owns it | no |
| Add an edge touching a private claim of the team | refused | same | yes, if the outsider can read the claim |
| Retract or patch an edge the team owns | refused, `not_owner` | same, and more edges become team-owned | yes |
| Add, evolve or remove a workflow step; deprecate a workflow | refused | same | yes |
| Add evidence to the team's public claim | allowed; the evidence and its mass function belong to the outsider's group, and the claim row's `truth_value` and labels are not written (`crates/epigraph-mcp/src/tools/claims.rs::update_with_evidence`) | same | no |

Two consequences:

* **88a74b48 creates most of the demand for edge proposals.** Until it is built, the outsider
  can still write the edge directly, and a team member who merged the same edge would own it
  personally under migration 120. Edge additions should therefore ship after 88a74b48 is built
  **[recommended]**.
* **An outsider's own link or evidence stays direct.** The outsider's group owns it, so there is
  nothing for the other team to approve. This design does not change that. Whether public
  claims should work that way is a question for the public edits policy (section 9).

### 1.3 Existing pieces to reuse (question 5)

| Piece | Reuse | Why it is not enough alone |
|---|---|---|
| Match candidates (`MatchCandidateRepo::promote_if_pending_conn`) | The decision pattern: the status flips only if the row is still pending and unchanged, in the same transaction as the write. | The table holds one unique claim pair, no diff and no tenancy (it is exempt and has no row security). Any caller with `claims:write` may decide a row; there is no owning-team check. |
| Rulings Docket (`epigraph_service::rulings_docket`) | A team-owned record claim for each decision, linked to its item, and the Explorer's sign-in step-up before a write. | It records a choice; it does not apply a change. |
| Candidate rows (migration 417, `CandidateStateRepository`) | The rule that a pending item moves no other claim's belief. | See section 2.1. |
| Share-with-team plans (`docs/tenancy/share-with-team.md`) | A frozen selection with a digest, checked again when applied. | It moves ownership and visibility, which this flow never does. |

A workflow-proposal flow with operator approval also exists outside this repository. It was not
examined for this document, so whether it can move onto this mechanism is **[open Q11]**.

## 2. The object (question 1)

### 2.1 A stored diff, not pending rows

Migration 417 already lets a claim or edge be stored as a `candidate` and committed later, which
looks like a ready-made proposal. It does not work across teams **[tree]**:

* The proposer cannot insert a row into the target's group, and a row in the proposer's own
  group can be decided only by that group's writers (`CandidateStateRepository::decide_claims`).
* An application session cannot change a row's owner afterwards
  (`epigraph_owner_immutable_guard`, migration 115).
* A current successor must sit in the same owner group as the claim it replaces (migration 153,
  `OPL02`), so a proposed rewording cannot wait in the proposer's group with its lineage set.
* Label changes, edge retractions and workflow steps are not rows that could be staged.
* Most reads still return candidate rows (417's header, section 3), so a pending proposal would
  show up in searches as if the team had said it.

So a proposal stores the change as data, outside `claims` and `edges` **[recommended]**.
Candidate rows keep their own purpose: work staged inside the group that will own it.

### 2.2 Tables or a graph node

ec700291 describes a proposal **node** in the proposer's group. That could be a labelled claim
carrying the diff in its properties, as docket records are claims. This document departs from
it **[recommended, open Q13]**:

| | Labelled claim | Own tables |
|---|---|---|
| Visible to both groups | no: a claim has one owner group, so it is private to the proposer's group or public | yes, with its own policy |
| Search and belief | must be excluded from every claim reader | never appears there |
| State and revisions | kept in properties, or one superseding claim per revision | columns and constraints |
| Cost | no new tables; graph tools work on it | a migration and new read paths |

### 2.3 Shape

Three new tables, each with tenancy from its first migration **[recommended]**. Names are
placeholders.

* **`change_proposals`**: id, title, reason, proposer (agent), proposer group, target ids, state,
  current revision number, and who decided, when and why. The **proposer's group owns the row**,
  as ec700291 asks; the target's group gets access through the policy in section 3.
* **`change_proposal_revisions`**: append-only. Each holds the ordered operations, the base
  snapshot (section 6) and a digest over both. A review names the digest it looked at, so an
  approval never carries over to text the reviewer did not see.
* **`change_proposal_reviews`**: append-only comments, change requests, approvals and
  rejections, each with its author and the revision digest.

**The database stamps who acted.** The proposer, the proposer's group, and the author of each
revision and review come from the session's bound principal, never from the request, and cannot
be changed afterwards. Without this, a writer of the target group could open a proposal in
someone else's name, merge it, and credit them with words they never wrote (section 5.2).

The target is named by a column, not by a graph edge. An edge would be visible in the target's
neighbourhood and would itself need an owner.

### 2.4 Operations

| Operation | Applied through [tree] | Approver needs |
|---|---|---|
| `claim.supersede` (new text) | `ClaimRepository::supersede_act_conn` | writer |
| `claim.labels` (add, remove) | the `update_labels` path | writer |
| `claim.retract` | the `retract_claim` path | admin |
| `edge.add` | the epistemic or hierarchical link path for that relationship | writer of the group that will own the edge |
| `edge.retract` (closes `valid_to`) | the `patch_edge` path | writer of the edge's owner group |
| `step.add`, `step.evolve` | the `add_step` and `evolve_step` paths | writer |
| `step.delete`, `workflow.deprecate` | the `delete_step` and `deprecate_workflow` paths | admin |

* A workflow's `executes` edge is never an `edge.*` operation. Plan membership changes only
  through the step operations, as `patch_edge` already enforces (`WEX01`, `WEX02`).
* Relationships that only an act may write (`supersedes`, `AUTHORED`, `CORROBORATED`) are
  refused inside `edge.add`, as the generic edge writers refuse them today.
* A proposal has **one owning group** and applies **all or nothing** **[recommended]**. A change
  across two teams is two proposals.
* The exception is `step.evolve`. It needs authority over **every** workflow that executes the
  step's lineage, which can span several teams, some of whose workflows the proposer cannot see
  **[open Q6]**.

## 3. Who can see a proposal

* **Opening one requires reading the target.** A target the proposer cannot read is answered
  "not found", exactly like one that does not exist.
* **The proposer's group and the target's owner group can read it** **[recommended]**. A row
  private to the proposer's group alone would be invisible to its reviewers. Ruling 780090bf
  sets a precedent: a cross-team research request is readable by both teams through a two-group
  policy on its own table. The two-group rule on `edges` is **not** a model for this: a
  co-owned edge is visible only to someone in **both** groups (migration 072), where a proposal
  must be visible to someone in **either**.
* **Whether proposals against public claims should themselves be public is [open Q3].** Public
  discussion is what both Wikipedia talk pages and open-source pull requests do. The narrower
  choice can be widened later; the wider one cannot be taken back.
* **Merging publishes the proposed text** at the target's visibility. The form must say so when
  the proposal is opened.
* **If the target changes owner while a proposal is open, access follows the new owner**
  **[recommended]**. The policy must therefore look up the target's current owner rather than
  read a stored group, which would keep showing the proposal to the old team and hide it from
  the new one. The lookup costs one read per row; measure it on the queue query.
* If the targets of one proposal end up in different groups, the merge is refused and the
  proposer must split it. Until then only the proposer's group can read it.

## 4. Review (question 2)

### 4.1 States

```
open  ->  changes_requested  ->  open (new revision)
open | changes_requested  ->  merged | rejected | withdrawn     (final)
```

* Only the proposer adds a revision or withdraws. A new revision clears earlier approvals.
* Rejecting requires a reason, as rejecting a candidate row does (`CND05`).
* "Stale" is computed when the proposal is read or merged. It is not a stored state.
* A proposal nobody answers stays open. Whether it ever expires is **[open Q7]**.
* A rejected proposal stays readable to both groups. The proposer may open another that cites
  it. Limits on repeats are **[open Q9]**.

### 4.2 Who approves

* **The authority to merge equals the authority to make the change directly**
  **[recommended]**, following 9d35d59c: a live writer of the owner group for edits, a live
  admin for retirements. A proposal that mixes them needs an admin.
* It is checked against live memberships when the merge runs
  (`GroupMembershipRepository::owner_group_control_conn`), on the target's owner at that moment.
* Any reader of the proposal may comment. Requesting changes or rejecting takes a writer of the
  owner group.
* **One approval merges.** Requiring more is a team setting that can come later.
* **`claims:admin` does not merge a proposal** **[recommended]**. That scope has an audited path
  for direct edits; using it here would let an instance administrator accept a change in a
  team's name. The same goes for the operator team's label grant (migration 392).

Still undecided:

* May an agent that is a writer approve, or only a person? **[open Q1]**
* May someone who writes both groups approve their own proposal? **[open Q2]**
* Who approves a change to a claim with no team behind it? World-owned claims have no writers,
  so nobody could merge **[open Q5]**.

## 5. Merge (question 3)

### 5.1 One transaction, as the approver

ec700291 sketches a database definer that applies the diff as the owning team. This document
recommends a different mechanism: run the existing acts of section 2.4 on **one transaction
stamped with the approver's own authority** **[recommended, open Q4]**.

* The approver already holds the rights each act checks, so every existing guard still runs:
  row security, operator binding, role checks, workflow authority, signing and belief wiring.
* A definer runs with row security off and would have to repeat each of those checks. Any guard
  added later would have to be added twice.

**The acts cannot be called as they stand** **[tree]**. Each MCP handler opens and commits its
own transaction, so a merge cannot call the handlers in sequence and stay atomic. Below them:

| Act | What a merge can call today | What it must still get from the handler |
|---|---|---|
| Supersede, retract claim | `supersede_act_conn`, `retract_act_conn`, on the caller's connection | the authority check |
| Labels | `ClaimRepository::update_labels_conn` | the authority check |
| Retract or patch an edge | `EdgeRepository::update_valid_to_and_properties`, on the caller's connection | the visibility check, the event |
| Add an edge | helpers in the MCP crate that take a transaction | the endpoint checks, the event |
| Add or delete a step | `epigraph_ingest_executor::add_step`, `delete_step`, on the caller's connection | the workflow authority check and its audit row |
| Evolve a step | `ClaimRepository::evolve_step_conn` | the authority check over the whole lineage |
| Deprecate a workflow | row-level functions only; the descendant walk is inside the handler | most of the act |

So the recommendation costs a refactor: move each act's checks and write into a shared function
that takes a transaction, with the handler and the merge as its two callers. Deprecation needs
the most work. Some work already runs **outside** the transaction for direct writes: embedding
always, and parts of the edge move and belief refresh after a supersede, retraction or step
evolution. A merge has the same gap between the change and its follow-on effects.

The steps:

1. Lock the proposal row. Require state `open` and the revision digest the approver sent.
2. Resolve the target's owner and check the approver's authority.
3. Lock the target rows and check the base (section 6).
4. Apply each operation in order.
5. Write the record: proposal state, approver, time, the resulting ids, and the record claim.
6. Commit. Any refusal rolls back everything and leaves the proposal open, with the refusal
   shown to the approver.

### 5.2 Ownership and credit

**Ownership is settled.** The team owns every row the merge writes: a successor stays in its
predecessor's group, and an edge follows its source end (7f5b905a, and 88a74b48 once built).

**Credit is not settled, and it conflicts with a rule in the tree.** ec700291 asks for the
proposer as author. Today a claim may name only an author who belongs to the writer's own human
operator. A successor or a new step written in the approver's session but attributed to an outsider is refused
with `OPL02` (`epigraph_require_attributable`, called from
`epigraph_claims_require_operator_binding`, migration 389). Running inside a definer does not
avoid this: the check is relieved only for a maintenance login.

| Option | Author of the new claim | Cost |
|---|---|---|
| (a) | the proposer; the approver is recorded as the one who merged | one new arm in the attribution check, admitted only for a row that a proposal being merged in this transaction produced |
| (b) | the approver; the proposer is named only on the proposal and its record claim | no database change, but the person who wrote the text is not its author of record |

**Option (a) is recommended [open Q4].** The proposer wrote the words. Ruling e434cc31 says a
successor records its actual writer as author, and does not say who that is when one person
accepts another's text. Reading it as the proposer is this document's interpretation; a literal
reading, the session that wrote the row, gives option (b). Git makes the same split: a commit
records its author and its committer separately. There is a precedent for the mechanism too:
eeef48e0 ruled that the attribution check be amended for one recorded administrative case. The
new arm must be driven by the locked proposal row, never by a session setting, because any
database session can set those.

For edges and labels, the proposer is recorded on the proposal and its record claim. An edge's
`writer_group_id` will name the approver's group, because the database stamps it from the
session.

### 5.3 The record

Following the pattern in section 1.1, a decision writes one record claim owned by the target's
team, linked to the claim or workflow it concerns, carrying the proposal id, the digest, the
proposer, the approver and the resulting ids. It should carry a label that default searches can
leave out. Whether a label-only change deserves a claim of its own is **[open Q10]**.

**Undo.** There is no "unmerge". The team reverses a merge as it reverses any other edit: another
supersede, a retraction, a step evolution. The record lists the ids to act on.

## 6. When the target has changed: stale bases (question 3, continued)

Each revision stores what the proposer was looking at. The merge compares it again under lock.

| Target | Stored base | Stale when |
|---|---|---|
| Claim text | claim id and `content_hash` | the claim is no longer current |
| Claim labels | claim id and its labels | the claim is no longer current, or a label to remove is already gone |
| New edge | both endpoints' ids | either endpoint is no longer current, or the approver cannot read one of them |
| Existing edge | edge id, `valid_to`, properties | it was retracted, re-pointed or had its properties changed |
| Workflow step | the workflow's latest generation, the step lineage and its current step | a newer generation exists, or the step moved on |

* **`updated_at` must not be used.** Migration 001's trigger bumps it on every update of the
  row, belief refreshes included, so busy claims would look stale all the time.
* A change in the target's **belief** does not make a proposal stale. The review page shows
  belief at opening and now.
* A stale proposal is refused with what changed, and nothing is written. The proposer rebases by
  adding a revision against the current target. There is no automatic merge of text: a claim is
  one statement, and combining two rewordings is a judgement.
* An operation whose result already holds (the label is present, the edge exists) is reported as
  already done, not as a conflict.

## 7. Fork or propose (question 4)

| You want to | Do this |
|---|---|
| Fix the team's own claim | Propose `claim.supersede`. When merged, the lineage continues in the team's group. |
| Say something different, under your own name | Write your own claim and link it to theirs. No approval is needed. |
| Run a different version of the team's workflow | Publish your own workflow with a `variant_of` link to theirs. The source end owns that link (7f5b905a), so it is yours. |
| Get your variant adopted | Propose the step changes against the original. |

A cross-team `supersedes` is never a fork. Migration 153 refuses it, because it would put one
team's claim at the head of another's lineage. `revises` stays what it is today: a parallel
version of a step within one lineage.

A rejected proposer can always fork. Rejection keeps a change out of the team's records; it does
not stop anyone from making their own statement.

## 8. Belief, notices and screens

### 8.1 Belief (question 6)

**A pending proposal contributes nothing** **[recommended]**. No claim, edge, mass function or
factor exists until the merge, so there is nothing to exclude from any calculation. Backlog
d24e7189, filed under ruling 780090bf, gives the same answer for candidate rows. On merge the
existing acts wire belief exactly as a direct write would. A rejected or withdrawn proposal
leaves no trace in belief.

The review page should show which claims a merge would affect. It should not promise a number
unless that number comes from the real calculation.

### 8.2 Notices (question 7)

* **The queue is the source of truth.** A team lists the open proposals on what it owns, and a
  proposer lists their own. Neither depends on an event being delivered.
* Events `proposal.opened`, `.revised`, `.reviewed`, `.merged`, `.rejected` and `.withdrawn`
  carry **ids only**, never titles, text or reasons. The `events` table has no row security, and
  the readers and the webhook fan-out hide an event only when it names a **claim** the reader
  may not see. A proposal id is not a claim id, so both need a matching check for proposals
  before the first such event is written.
* How a person is told (Explorer badge, webhook, mail or chat) is **[open Q8]**.

### 8.3 Surfaces

* **API and MCP:** open, revise, comment, request changes, reject, withdraw, merge, get and list,
  in one shared core that both transports call, as the docket does.
* **Refusals that help:** where a direct write is refused with `not_owner`, the message can say
  that a proposal is possible. It must not turn the write into a proposal by itself.
* **Explorer:** a proposals page beside the Rulings Docket, showing the diff, the base and
  current values, the reviews and any staleness. Decisions use the docket's step-up: a browsing
  session stays read-only until the viewer grants a write.

## 9. The public edits policy this depends on

This document says how a proposed change travels. It does not say when an outsider **must** use
one on a public claim. That belongs to a public edits policy, which is still to be written. The
operator has named Wikipedia's policies and the classic git workflow as likely guidance, without
choosing between them or adopting a rule from either.

What each offers, as background:

| Source | Practice | Bearing on this design |
|---|---|---|
| [Wikipedia, protection policy](https://en.wikipedia.org/wiki/Wikipedia:Protection_policy) | Pages are open to edit by default; protection narrows that page by page. | The opposite default to team ownership. |
| [Wikipedia, edit requests](https://en.wikipedia.org/wiki/Wikipedia:Edit_requests) | Someone who cannot or should not edit a page asks for a specific change; a decline is answered with a reason. | Close to a proposal: an exact change, a named decision, a reason. |
| [Wikipedia, pending changes](https://en.wikipedia.org/wiki/Wikipedia:Pending_changes) | An edit is saved, marked as pending, and hidden from the general public until a reviewer accepts it. Accepting is a quick check, not an endorsement. | Raises what a merge means here: "the team agrees", or only "this is not abuse". |
| [Wikipedia, bold-revert-discuss](https://en.wikipedia.org/wiki/Wikipedia:BOLD,_revert,_discuss_cycle) | Edit first, discuss if reverted. This page is an explanatory essay, not a policy. | An edit-first model would need fewer proposals and a clear right to revert. |
| [git request-pull](https://git-scm.com/docs/git-request-pull) | Names the commit the change starts from, where to fetch it, and where it ends. The maintainer decides. | The base, the diff and the owning team's decision. |

Questions for that policy, not answered here:

* Is a public claim changed by proposal first, or edited openly and reverted if wrong?
* Are there protection levels, and who sets them?
* What may an outsider attach directly to a public claim, and may the owning team object?
* Where does a proposer go when a team rejects a change or does not answer?

If the policy chooses open editing for some public claims, this flow still serves the rest:
private claims, protected claims, retirements and workflows.

## 10. Open questions for the operator

Each has a recommendation. None is decided.

1. **Q1. May an agent approve?** (a) Any live writer, agent or person, as for direct edits.
   (b) Only a registered person. (c) A team setting, starting at (b). *Recommended: (c).* A
   merge accepts an outsider's words in the team's name, but teams run by agents may want (a).
   Letting an agent approve departs from the pattern in section 1.1, where a person decides.
2. **Q2. May you approve your own proposal?** (a) Yes, if you write the target's group.
   (b) No, and neither may an agent bound to the same person. *Recommended: (b).* Someone who
   writes the group can make the change directly, so nothing is blocked.
3. **Q3. Who can read a proposal against a public claim?** (a) The two groups only.
   (b) Everyone. (c) The two groups, with an option for the proposer to make it public.
   *Recommended: (a) first,* then revisit with the public edits policy.
4. **Q4. How is a merge applied and credited?** Mechanism: (a) existing acts as the approver, or
   (b) a new definer. Author of a merged claim: (a) the proposer, or (b) the approver.
   *Recommended: (a) and (a)* (section 5). The mechanism costs the refactor in section 5.1;
   the credit needs a ruled change to the attribution check.
5. **Q5. Who approves changes to world-owned claims?** (a) Nobody: such proposals are refused.
   (b) A platform custodian, through the maintenance path. (c) A named curator team.
   *Recommended: (a) for the first version.* Tenancy gives custodians no write authority on an
   application session, so (b) and (c) each need their own design.
6. **Q6. What about a step shared by several teams' workflows?** (a) Refuse `step.evolve` unless
   one group owns them all. (b) Collect one approval per owning team. *Recommended: (a) first.*
   The refusal must not reveal a workflow the proposer cannot see.
7. **Q7. Do unanswered proposals expire?** (a) Never. (b) Closed after a set time, with notice.
   (c) Left open and marked idle. *Recommended: (c).* Silence is not a rejection. It should
   never count as approval.
8. **Q8. How is a team told?** (a) Queue and Explorer badge only. (b) Also webhooks. (c) Also a
   message to the team's admins. *Recommended: (a) first.*
9. **Q9. What limits unwanted proposals?** (a) A cap on open proposals per proposer and target
   group. (b) A team may block a proposer. (c) Both. *Recommended: (a) in the first version,* so
   that one agent cannot fill a team's queue.
10. **Q10. Does every decision write a record claim?** (a) Yes. (b) Only when a claim's text, an
    edge or a workflow changes; label changes stay on the proposal. *Recommended: (b).* This
    departs from the pattern in section 1.1, which records every decision.
11. **Q11. Do existing flows move onto this?** (a) No: match candidates and workflow proposals
    keep their own tables. (b) They become kinds of proposal. *Recommended: (a) for match
    candidates,* which a machine produces in bulk and which have no proposer to answer. For the
    workflow-proposal flow, examine it first.
12. **Q12. May an outsider propose a brand-new claim for a team to own?** (a) Not at first.
    (b) Yes, as a `claim.create` operation. *Recommended: (a).* The outsider can publish it and
    link it.
13. **Q13. What is a proposal stored as?** (a) Its own tables. (b) A labelled claim in the
    proposer's group, as ec700291 describes. *Recommended: (a)* (section 2.2).

## 11. Build order, once ruled

Not filed as backlog items yet: ec700291 asks for a ruling on this document first.

1. Schema: the three tables, tenancy, the state guard, an undo runbook, and the authority
   documentation that a new table or guard requires.
2. The refactor of section 5.1, one act at a time, with no change in behaviour. Each act is
   needed only by the step that ships it.
3. Core and merge for `claim.supersede` and `claim.labels`, with the credit arm of section 5.2
   if Q4 is ruled that way.
4. REST and MCP surfaces, the queue, and event redaction for proposals.
5. Explorer pages with step-up.
6. Retirements and workflow steps.
7. Edges, after the migration and backfill for 88a74b48.

Tests that must exist before the first release:

* A proposal, open, rejected or withdrawn, changes no claim, edge or belief value.
* A proposal, revision or review that names someone else as its author is refused.
* An outsider cannot merge, and neither can a team member removed after the proposal opened.
* A writer cannot merge a retirement.
* An approval of revision 1 does not merge revision 2.
* Two approvers racing apply the change once.
* Each row of the staleness table refuses with nothing written; a belief refresh does not.
* If the last operation fails, the earlier ones are rolled back.
* After the target changes owner, the old owner cannot merge and the new one can.
* A target or workflow the caller cannot read is answered as not found.
* The credit arm is refused outside a merge, and for any author other than the proposer.
* No event discloses a proposal to someone who may not read it.

## 12. Limits of this document

* It rests on reading the code and migrations at the commit above. No prototype was built.
* No production data was measured. Before building, measure how many recent edges between public
  claims were written by someone outside the source claim's group: that is the demand 88a74b48
  will create. Also measure how many current public claims are world-owned (Q5).

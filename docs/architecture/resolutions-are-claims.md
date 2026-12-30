# Resolutions are claims

Status: built with migration 471 (backlog 915dc064).

A person who settles a challenge, or a conflict between two claims, makes an
assertion: "this was weighed, and this is the answer". That assertion is now a
claim, with an author, evidence and a reasoning trace, so it can itself be
challenged. Settling the same thing again no longer overwrites the first
answer: it adds a claim that challenges the earlier ones.

## Records and links

| Record | What it holds |
|---|---|
| The resolution claim | The decision in words. Author: the person who resolved. Labels `resolution` and `telemetry`. Its evidence and reasoning trace come from the request. |
| A row of `claim_resolutions` | The links: what was settled, the claim decided against, the winner, the verdict, the earlier resolutions it competes with, and the challenge it filed on each. Written only by `epigraph_resolution_record`; afterwards only its tenancy follows its claims, and a seal removes its words. |
| The automatic challenges | Ordinary pending `challenges` rows on the earlier resolution claims, filed by the new resolver. Their ground is the new resolution claim, reached through the row above. |

No `edges` row links a resolution to what it settles. An edge between claims
can carry belief; the table cannot.

## What is one subject

A *subject* is a thing with one answer: a challenge, or an unordered pair of
claims. (a, b) and (b, a) are one subject. The challenge that a conflict
resolution files on the losing claim shows the conflict's answer, so it could
belong to either. The rule:

1. a challenge that has a subject of its own is answered there, always;
2. else it belongs to the conflict, for someone who can read both claims and
   the answer in force;
3. else a subject of its own is opened for it now.

So a writer of a claim's group can always answer a challenge on that claim,
whatever anybody else recorded about it.

## What one act writes

1. **First resolution.** One resolution claim; the challenge is settled. For a
   conflict, an accepted challenge is filed on the losing claim.
2. **A later resolution.** One resolution claim, and one pending challenge on
   the resolution in force and on every other undecided one. What is in force
   does not change.
3. **Settling the challenge on a resolution** is itself a resolution of that
   challenge: case 1 again.

*Undecided* means: it may still replace the one in force without anybody taking
back an answer. A plain chain (challenge the previous one only) is simpler, but
rejecting the middle of three then loses the third. Resolutions that already
lost to the one in force are not challenged again.

Nothing is written in answer to a row, only to a call, so nothing recurses. A
resolution about a resolution is at most 12 levels deep, and a subject has at
most 32 undecided resolutions; beyond that the act is refused (`RSV03`) with
what to do instead.

Acts on what two sessions can both settle share at least the claim they settle,
and wait for each other on one lock per claim, taken in id order: the claim, and
those it is about, down to the bottom. Rows are locked after that, by id. An act
takes no lock on a claim its session cannot read, so it does not wait for one.
Two sessions that each read a different side of a conflict meet on the challenge
rows that show its answer: whoever comes second works them out again. A
deadlock with a writer outside this path is answered as
"retry", with the code `lock_conflict`, and nothing was written.

## Which resolution is in force

`epigraph_resolution_subject` is the only place that decides this:

* the first resolution is in force from the start;
* it stays in force, shown as **disputed**, while a challenge on it is open;
* if the challenge a later resolution filed on it is accepted, that resolution
  takes its place; if it is rejected or withdrawn, the earlier one stands;
* if some other challenge on it is accepted, none is in force, the subject is
  under review, and the next resolution is in force at once.

"The earlier one stands while disputed" is a working reading, not a settled
policy. Changing it means replacing that one function.

`challenges.state` always equals what that function says: every act writes the
new answer to each challenge it affects, in the same transaction, with the name
of the person whose resolution stands. An act that would change the answer
about a claim needs write access to that claim's group (`RSV02`); a dispute
decides no more than its judge could decide directly.

`under_review` is not a decision: it writes no claim, and it is refused on a
challenge that already has a resolution claim (`RSV04`).

## Who may do what

Unchanged. A writer of the challenged claim's owning group settles a challenge,
a challenge on a resolution claim included. A conflict also needs
`claims:admin`. The challenger may withdraw, except the challenge that shows a
conflict's answer (`RSV09`).

A resolver may settle the challenge on their own answer, as any other writer of
the group may. Every reader is shown that the same person did both
(`settled_own_dispute`).

A resolution is not superseded, retracted or merged (`RSV08`): resolve again.

## Who owns it and who sees it

The *named claims* are the challenged claim, or both claims of a conflict.

* All public: the resolution is public, owned by the group that owns the claim
  decided against. The writer is credited as author, not as owner.
* Private in one group that the resolver can write: private to that group.
* Otherwise (private in two groups, or a private winner in a group the resolver
  only reads): **kept to one side**, that of the claim whose challenge it
  settles: the losing claim when that challenge is accepted, the upheld one when
  it is rejected. The resolution is private to that claim's group and says in
  every field what was decided about this claim, without the other claim. A
  reason that gives the other claim's id is refused (`RSV01`). The record, which
  has the link, is readable only to someone who can read both claims.

The rule keeps holding:

* when a named claim narrows or moves, its resolutions follow; if two named
  claims end private in different groups, the resolution goes to its author's
  own group;
* a public resolution follows its public claim to a new owner, and with it who
  may settle a challenge on it;
* a resolution that was public before its claim narrowed is public again when
  the claim is; one that was written privately stays private;
* a resolution cannot be made wider than the claims it names (`RSV06`).

`epigraph-operator` restrict, regroup, re-own and their reversals take the
resolutions of a listed claim along, and those about the resolutions, in the
same batch, manifest and census. A claim is held, with the reason `resolution`,
when one of its resolutions could not go along or would be split between
groups. The workflow and seed re-owning tools hold claims with resolutions.

## Sealing

A seal takes the words of every resolution that names the sealed claim, and of
every resolution about those, in whatever group they live: text, versions,
vectors, evidence, reasoning, details, the copied earlier answers and learning
events. A resolution kept to one side goes with the claim it settles only:
sealing the other claim, which that side may not be able to read, changes
nothing that side can read. From the record, which only readers of both claims
see, the copied earlier answers on the sealed claim go. A resolution being
written about one of these while the seal runs is waited for, and its words go
too. Who decided what, and which resolution stands, stay, and of its labels the
server's own two, `resolution` and `telemetry`: they keep the blanked text out of
embeddings, so of recall by meaning, and out of decomposition. The trigger is on the
ciphertext row, so no sealing path can leave it out, an older binary's included.
Unsealing does not bring the words back; the seal preview says so. An outsider's
own challenge keeps its text, as on the claim itself.

## What a reader sees

`list_challenges`, the challenge read route and `get_claim` show, for each
resolution the caller may read: the resolution claim's id, who made it and
when, the verdict, whether it is in force, whether it is disputed, whether its
author settled their own dispute, and the resolutions it challenges.

The public loser of a conflict sees that a conflict was decided against it. The
winner and the reasons are in the resolution claim.

## What does not move

Accepting a challenge changes no claim's truth value, belief interval or mass
function, and neither does a resolution claim or an automatic challenge. The
resolution claim starts at 0.5 with no mass function of its own. Its evidence
row queues the resolution claim itself for recomputation, as for any new claim
with evidence. No claim it names is queued.

The `telemetry` label keeps resolution claims out of embeddings, semantic
recall, the novelty gate and cross-source matching. Lexical search can find
them, under the normal visibility rules. Each resolution's text carries its own
act id, so two identical decisions are two claims.

## Limits

* Challenges settled before migration 471 have no resolution claim. The next
  resolution is recorded as the first, keeps the old answers in
  `prior_decision`, and takes over an older conflict that was settled the other
  way, so one side is marked as the loser. No claim is written in an earlier
  resolver's name.
* `RSV01` finds the other claim's id, not a description of it. The words are
  the resolver's.
* A conflict kept to one side does not challenge an earlier answer that the
  resolver cannot read.
* A resolution that was displaced and then restored is not disputed by those
  made in between.
* Words written in a resolution after its claim was sealed are plaintext in the
  group that holds the claim.
* The words of a resolution kept to one side stay in plaintext, readable to that
  side's readers, after the other claim is sealed. `RSV01` keeps the other
  claim's id out of them, not a description. The seal preview says so.
* Readers of opposite sides of one conflict still wait for each other on the
  challenge rows that show its answer. Should one of them commit while the other
  checks what its act would change, the other can be refused (`RSV02`) with
  nothing written; the same call then goes through.
* A resolution that its author's own group holds can move, with a claim that
  the author cannot read, while a dispute about it is being written. The new
  resolution then stays in the author's group.
* After an operator restriction, the reversal by manifest makes the resolutions
  public again; another widening of the claim does not.
* A resolution written after a regroup or re-own run is in no manifest, so the
  reversal holds the claim it settles.
* A binary older than 471 still settles by overwriting the challenge row, and
  is refused (`RSV04`) on a challenge that a resolution claim answers. Its
  conflict route files another accepted challenge without a resolution claim;
  the next resolution takes that one over.

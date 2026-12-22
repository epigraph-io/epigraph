# Resolutions are claims

Status: built with migration 453 (backlog 915dc064).

A person who settles a challenge, or a conflict between two claims, makes an
assertion: "this was weighed, and this is the answer". That assertion is now a
claim, with an author, evidence and a reasoning trace, so it can itself be
challenged. Settling the same thing again no longer overwrites the first
answer: it adds a second claim that challenges the first.

## Records and links

| Record | What it holds |
|---|---|
| The resolution claim | The decision in words. Author: the person who resolved. Labels `resolution` and `telemetry`. Its evidence and reasoning trace come from the request. |
| A row of `claim_resolutions` | The links: what was settled (a challenge, or an unordered pair of claims), the claim decided against, the winner, the verdict, the earlier resolution it challenges, and that automatic challenge. Append-only; written only by `epigraph_resolution_record`. |
| The automatic challenge | An ordinary pending `challenges` row on the earlier resolution claim, filed by the new resolver. Its ground is the new resolution claim, reached through the row above. |

No `edges` row links a resolution to what it settles. An edge between claims
can carry belief; the table cannot.

The pair (a, b) and the pair (b, a) are one subject. The challenge that a
first conflict resolution files on the losing claim belongs to the conflict:
settling that challenge again is a re-resolution of the conflict.

## What one act writes

1. **First resolution.** As before (the challenge is settled; for a conflict,
   an accepted challenge is filed on the losing claim), plus one resolution
   claim.
2. **A later resolution.** One resolution claim and one pending challenge on
   the resolution in force. The settled challenge does not change.
3. **Settling the challenge on a resolution** is itself a resolution of that
   challenge: case 1 again. One resolution claim, no new challenge.

A person's act writes one claim and at most one challenge. Nothing is written
in answer to a row, only to a call, so nothing recurses.

Acts on one subject, and on every challenge that hangs from it, wait for one
another on a single lock. Of two simultaneous resolutions one is first and the
other challenges it; neither fails.

## Which resolution is in force

`epigraph_resolution_in_force` is the only place that decides this:

* the first resolution is in force from the start;
* it stays in force, shown as **disputed**, while a challenge on it is open;
* if the automatic challenge on it is accepted, the resolution that filed it
  takes its place; if it is rejected or withdrawn, the earlier one stands;
* if some other challenge on it is accepted, none is in force, the subject is
  open again, and the next resolution is in force at once.

"The earlier one stands while disputed" is a working reading, not a settled
policy. Changing it means replacing that one function. For "the newest stands
while disputed", its loop would also follow a pending challenge that
`claim_resolutions.auto_challenge_id` names. It must not follow other pending
challenges: at that moment the challenge being filed has no row yet.

When what is in force changes, the state of the settled challenge follows it,
through `epigraph_resolve_challenge`, naming the person whose act changed it.
If that person may not settle that challenge, its row is left alone; readers
still see the right answer, because they ask the function.

`under_review` is not a decision: it writes no claim, and it is refused on a
challenge that already has a resolution claim.

## Who may do what

Unchanged. A writer of the challenged claim's owning group settles a
challenge, a challenge on a resolution claim included. A conflict also needs
`claims:admin`. The challenger may withdraw. The one difference is that
settling twice adds a claim instead of replacing the first answer.

## Who owns it and who sees it

The *named claims* are the claims settled: the challenged claim, or both
claims of a conflict.

* All public: the resolution is public, owned by the group that owns the claim
  decided against. The writer is credited as author, not as owner.
* Private in one group: the resolution is private to that group, and the
  resolver must be able to write there.
* Private in two different groups: refused. One owning group cannot express
  "people who can read both", and either choice would show one team's claim to
  the other.

The rule keeps holding. When a named claim narrows or moves, its resolutions
follow; a resolution cannot be made wider than the claims it names. If two
named claims later become private in different groups, the resolution moves to
its author's own group.

A `claim_resolutions` row is readable only to someone who can read the
resolution claim and every claim it names. The challenge filed on the losing
claim says only that a conflict was decided against it; the reasons and the
winner are in the resolution claim.

## What a reader sees

`list_challenges`, the challenge read route and `get_claim` show, for each
resolution the caller may read: the resolution claim's id, who made it and
when, the verdict, whether it is in force and whether it is disputed, and for
a later resolution the one it challenges.

## What does not move

Accepting a challenge changes no claim's truth value, belief interval or mass
function, and neither does a resolution claim or an automatic challenge. The
resolution claim starts at 0.5 with no mass function of its own.

The resolution claim's own evidence row queues the resolution claim itself for
recomputation, as any new claim with evidence does. No claim it names is
queued.

The `telemetry` label keeps resolution claims out of embeddings, semantic
recall, the novelty gate and cross-source matching, as for other operational
claims. Lexical search has no label filter, so exact words can still find one.
Each resolution's text carries its own act id, so two identical decisions are
two claims.

## Limits

* Challenges settled before migration 453 have no resolution claim. The next
  resolution of one is recorded as the first and keeps the old answer in
  `prior_decision`.
* A resolution's words are the resolver's. Sealing a named claim does not
  encrypt them; moving the claim hides them.
* A statement that moves a private resolution claim to another group before the
  claims it settled is refused (`RSV06`). Move the settled claims first; their
  resolutions follow. One statement that moves all of them works.
* The person who resolves again may also settle the challenge that act filed,
  if they may write the resolution claim's group. That is today's rule for any
  challenge, and is not narrowed here.
* A binary older than 453 still settles by overwriting the challenge row. It
  writes no resolution claim, and the record keeps the earlier answer.
* Superseding a resolution claim makes a plain claim that nothing here
  follows. Correct a resolution by resolving again.

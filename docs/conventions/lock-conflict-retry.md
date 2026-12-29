# A write that lost a lock conflict: code `lock_conflict`

Two writes that touch the same claims can wait for each other. The database
then stops one of them and lets the other through. When the one it stopped
kept nothing, its caller is told to send it again, with a code to recognise
the answer by. The words of the message may change; the code does not.

## REST

A `409` with `details.code` `lock_conflict` and `details.retryable` `true`:

```json
{
  "error": "Conflict",
  "message": "Conflict: another change to the same claims was running at the same time, so the database stopped this one; nothing was changed: retry the call",
  "details": {
    "code": "lock_conflict",
    "reason": "another change to the same claims was running at the same time, so the database stopped this one; nothing was changed: retry the call",
    "retryable": true
  }
}
```

Any other `409` (a claim that is not current, a challenge that is settled) has
no such code, and sending the same request again gets the same answer.

## MCP

A JSON-RPC error with code `-32600` (`INVALID_REQUEST`), and the same two
fields in its `data`:

```json
{
  "code": -32600,
  "message": "another change to the same claims was running at the same time, so the database stopped this one; nothing was changed: retry the call",
  "data": { "kind": "conflict", "code": "lock_conflict", "retryable": true }
}
```

`resolve_challenge` and `withdraw_challenge` have other words for a deadlock,
and their `data` also names the challenge. A share has words of its own for a
claim that was joined to it while it ran and that another change holds, and so do
publishing, sharing and taking back for claims that stay in use: they open with
`VIS04:`, and the code beside them is still `lock_conflict`. `batch_submit_claims` answers per
entry: a refused entry has `code` and `retryable` beside its `error` and
`kind`, nothing of that entry was kept, and that entry alone can be sent again.
`batch_link_epistemic` in mode `per_edge` does the same in the entry's `error` and
`error_data`; in mode `all_or_nothing` the whole call is answered as above.

## What a client does

Compare the code, not the status, the message or the kind. On `lock_conflict`,
send the same call again after a short pause, a bounded number of times.

Preview a share again (`dry_run`) before sending it again: a revision of one
of its claims may have been saved in between, and a share takes the saved
revisions along unless `hull` is false.

## Who answers it

- every REST route that attaches a row to a claim
  (`crates/epigraph-api/src/middleware/attach_conflict.rs`, `ATTACH_ROUTES`)
  and every such tool (`crates/epigraph-mcp/src/errors.rs`, `ATTACH_TOOLS`),
  for a deadlock and for a wait that passed the session's `lock_timeout`;
- every route and tool that writes a link, marks or un-marks a duplicate, supersedes a claim
  or consolidates claims (`LINK_ROUTES` and `LINK_TOOLS` in the same two files), for the
  same two: a link locks its ends (544), so it can meet an act on one of them;
- a promote or reject of a match candidate, over REST and MCP, for the same two;
- an evolve of a step whose row or lineage other writers kept for ten seconds;
- the acts that settle a dispute (resolve or withdraw a challenge, resolve a
  conflict) and those that publish, share or narrow claims, for a deadlock;
- a share, preview included, for a late claim that another change holds;
- a publication, share or take-back whose claims, or links being written to them,
  another writer kept for 5 seconds, or for the session's `lock_timeout` when that
  is shorter (545);
- every write of a claim that waited three seconds for the lock that keeps two
  rows of one text apart, because a document ingest or another write holds it
  (or, rarely, one whose lock has the same 32-bit key);
- a document or workflow ingest that waited for another one's locks, or for its
  paper's row, until the session's `statement_timeout`. One sent with
  `wait: false` tries again by itself.

A `VIS04` refusal that says a claim changed owner or visibility meanwhile is
not one of these: nothing was changed there either, but what the act would do
may be different now, so it keeps the code `VIS04` and is looked at again
before it is sent again.

Any other route or tool answers a lost lock conflict as the server fault it is
to it. The code and the sentences it goes with are defined once, in
`crates/epigraph-core/src/lock_conflict.rs`. A path that may already have
committed part of its work must not use them.

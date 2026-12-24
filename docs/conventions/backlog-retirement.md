# Backlog Retirement Convention

**Authoritative source:** `docs/superpowers/specs/2026-05-16-backlog-retirement-design.md`

## Filing a backlog item

Use `submit_claim` (or `memorize`) with `labels=["backlog"]` and a self-contained
description of the issue. Include enough context that a future agent or human can
act on it without the original conversation.

## Filing backlog items: evidence tier

A backlog item says something is wrong. How that was established decides
whether anyone should plan work on it yet.

- **`backlog-candidate`.** Label an item `backlog-candidate` (alongside
  `backlog`) when its only support is static reading (a code trace nobody
  executed) or testimony (someone reported it). The item is open and visible
  like any other; it is just not ready to plan until it is re-measured.
- **Re-measured** means the defect was confirmed on the current ref, with the
  evidence cited:
  - *Structural* claims (dead code, doc drift, a duplicated constant):
    `git grep` / `git show` on the current `main` is enough.
  - *Behavioural* claims (a wrong result, a race, a refusal) need an executed
    test, a reproduced call, or a read of the deployed system.
- **The re-measurer removes `backlog-candidate`**, citing the evidence (what
  was run, and on which ref) on the item itself. `update_labels` carries no
  text, so use one `patch_claim` call that both removes the label
  (`remove_labels: ["backlog-candidate"]`) and merges the evidence into the
  item's `properties`, e.g.
  `{"remeasured": {"ref": "<commit>", "evidence": "<what was run>"}}`. The
  ownership rules under "Who may retire an item" apply to that patch as to
  any other, and it never touches `resolved`.
- **A candidate is never closed for being unmeasured.** An item nobody has
  re-measured stays open as a candidate; it is not resolved, refuted or
  dropped for that reason. `backlog-candidate` is never a substitute for
  `resolved`: retiring a candidate still goes through `resolve_backlog_item`.
- **Backlog items only.** The tier governs backlog promotion. General claims
  are unaffected: their admission and belief do not change
  (`6e7a6c69`).

To list only the items ready to plan, add `backlog-candidate` to
`exclude_labels` in the open-backlog query below (`exclude_labels` drops a
claim carrying any of the listed labels).

## Retiring a backlog item

**ALWAYS use `mcp__epigraph__resolve_backlog_item`.** This single tool call both
creates a resolution claim (labelled `["resolved"]`, prefixed with `"Resolves
<id>: "`) AND patches the original claim's labels with `add=["resolved"]`.

Do NOT:
- File a free-text "Resolves <UUID>" claim alone. The original keeps the
  `[backlog]` label and stays visible in every backlog query forever.
- Use `supersedes`/`is_current` for status. Those are reserved for *epistemic*
  claim replacement (one claim refining another's factual content), not
  operational status.

If you find yourself reaching for raw SQL or `update_labels` after a resolution,
that's a sign you should be using `resolve_backlog_item` instead.

The `resolved` label is the backlog's own retirement mechanism. How every
other table retires a row (`is_current`, `retracted_at`, `valid_to`, `retired`,
the workflow sentinel), and the filter each reader must apply, is in
`docs/conventions/no-longer-in-force.md`.

## Who may retire an item

Teams own claims; writers get credit. A claim's AUTHOR is who wrote it, and
CONTROL of it belongs to the group that owns it (`owner_group_id`). So
`resolve_backlog_item`, and `update_labels`, `patch_claim` and
`update_with_evidence`'s `labels` merge, admit a caller that holds, in the
group that owns the original:

- a writer or admin membership (direct, or derived from a role bound to the
  group); or
- the operator-team label grant (an agent operated by the team's admin may
  write the team's labels, and only its labels).

Over HTTP, `PUT` / `PATCH /api/v1/claims/:id` and
`PATCH /api/v1/claims/:id/labels` ask the same owner-group rule, on the
write's own stamped transaction, and a `claims:admin` token also passes,
through the audited admin path when it does not write the group. The rule is the same on every transport and
for every label, `resolved` included: on stdio the caller is the server's own
agent.

Refused, with `data.error = "not_owner"`, `data.rule = "not_claim_writer"`
and nothing written: the author of a claim its group owns when the author is
not (or is no longer) a member of that group; the author's operator or
delegate without a membership of its own; and every caller on a claim the
memberless world or seed group owns (only `claims:admin` retires those). An
agent whose model was bumped retires its predecessor's items when both write
the group that owns them.

A refusal is not a reason to file a free-text "Resolves <UUID>" claim. Have a
writer of the owning group retire the item. The rule's implementation and its
reasoning are in `crates/epigraph-mcp/src/tools/claims.rs`
(`require_owner_or_admin`) and `crates/epigraph-db/src/repos/group_membership.rs`
(`owner_group_control_conn`).

## Querying open backlog

```python
mcp__epigraph__query_claims_by_label(
    labels=["backlog"],
    exclude_labels=["resolved"],
    current_only=True,
)
```

This returns claims labelled `backlog` that are not also labelled `resolved`
and have not been epistemically superseded. The result is the live, actionable
backlog — not the historical "everything ever filed" view.

## Drift safety net

A daily reconciler (`scripts/reconcile_backlog_labels.py`) scans for cases
where someone filed a free-text "Resolves <UUID>" claim without using
`resolve_backlog_item`, and back-fills the label patch. It patches only an item
that one current claim plainly states it resolves: "Resolves <UUID>" (or Closes,
Fixes, Supersedes) opens the claim or one of its sentences and ends there. After
the id it accepts only the change ("(PR #12)", "in PR 12", "in commit <sha>"), a
word for done (": done", ": fixed") and a full stop or the end of the claim, and
no word elsewhere in the claim may suggest that work is left ("not", "except",
"TODO", "remaining"). It is a wording check, not a proof: write one item per
sentence, "Resolves <UUID>.", only when all of it is done.

Everything else is logged for human triage at
`docs/superpowers/reports/reconciler-needs-review.log`: any other wording near
such a word, including every id of a list; several resolution claims for one
item; 8-char prefix collisions among open backlog UUIDs; an item that is no
longer current (with the open item it leads to); and an item that changed after
the resolution claim was written, which may have been reopened. The API keeps no
history of label edits, so any later change to the item counts, and an item
reopened by hand is not closed again on the same claim.

It is a dry run unless passed `--apply`. A dry run prints one
`WOULD-PATCH <backlog_id> via <resolved_claim_id>` line per unambiguous match
and counts them in the summary's `patched=N`; under `--apply`, `patched=N`
counts successful PATCHes and the run exits 1 if any PATCH failed (HTTP
error or transport error). Both modes append ambiguous matches to the
needs-review log; only `--apply` sends label PATCHes.

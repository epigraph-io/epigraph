# Bug-report intake: what a reporter sees, and what triage may write

An agent that is not a member of the group that triages bugs reports one with
the MCP tool `submit_bug_report`. The report is one claim, authored by the
reporter and owned by the instance's configured intake group. A reporter outside
that group cannot read the claim back; it sees its own reports through
`list_my_bug_reports`, whose columns `epigraph_my_bug_reports` (migration 272)
decides.

## What the reporter view discloses

Two disclosures are accepted (operator ruling 9ce55230, 2026-12-20, on backlog
e690866c). They are intended behaviour, not open defects.

1. **Every label triage writes, while the report is in the current intake
   group.** The view shows the claim's live labels unfiltered, with its live
   title, `resolved` and `is_current`. That is how a reporter follows what
   happened to its report.
2. **That a moved report still exists.** A report that another group now owns,
   because triage moved it or because the operator configured a different intake
   group, stays in its reporter's list. It shows only the title and labels it
   was filed with, and `resolved` and `is_current` are null, so nothing its new
   owner wrote is shown. The list joins to the claim, so a report whose claim
   has been deleted drops out: a listed report is one that still exists.

Only the reporter gets this view, and only of reports it filed.

## The triage label rule

Treat every label on an intake report as text its reporter will read.

- **Write** classification a reporter may see: `severity:<x>`,
  `component:<x>`, `backlog`, `resolved`, a generic status word.
- **Never write as a label** an internal id (a claim, group or agent id, or a
  private ticket number), a private group, host or person's name, or a note
  about the report or its reporter. Put that on a separate claim in the triage
  group that cites the report.
- Moving the report to another group stops the reporter seeing labels written
  after the move. It does not take back a label the reporter could already
  list, so move first and label second when a label must stay private.

Nothing enforces this rule: the database does not check a label's text.

## When to reconsider

Filtering the reporter view to the filed labels plus a fixed set of status
words was considered and not chosen. Revisit that when the first report arrives
from an agent acting for a different human than the triagers, or when triage
starts writing labels that carry ids on intake reports.

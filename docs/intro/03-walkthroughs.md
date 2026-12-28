# Walkthrough: a repository's history as a domain

This page sets up one knowledge domain from start to finish: a git repository
whose commits follow the Epistemic Commit Protocol (`type(scope): claim` plus
**Evidence**, **Reasoning** and **Verification** sections, as in
[`CLAUDE.md`](../../CLAUDE.md)). The tool is `ingest_git`
(`crates/epigraph-cli/src/bin/ingest_git.rs`). In PR mode it turns one merged
pull request into a `repo → PR → commit` claim tree. The reconciler,
`scripts/git_ingest_reconciler.py`, runs it for each newly merged PR.

The dry-run output below was captured against this repository's `main`. The
live write in step 2 of the end-to-end task has **not** been run for this
page. Its description comes from the code.

## Config keys

`ingest_git --pr-ingest` takes the PR's metadata as flags. These are required:
`--repo-slug`, `--pr-number`, `--pr-title`, `--merge-sha`, `--merged-at` and
`--rev-range` (the PR's own commits, `A..B`). These are optional: `--pr-body`,
`--pr-author`, `--repo` (the clone, default `.`), `--endpoint` (default
`http://localhost:8080`), `--token` (else `EPIGRAPH_TOKEN`),
`--author-key-file` (else `EPIGRAPH_GIT_AUTHOR_KEY_FILE`),
`--orchestrator-id` and `--dry-run`.

A live run also needs the author key file: 64 hex characters (32 bytes,
`openssl rand -hex 32`, kept private to the ingest host). Every author's
agent key is derived from that secret and the author's email, and the
repository node's system agent from the secret alone. Without the secret the
key would be a function of the email, which anyone can read in `git log`,
and the server gives each newly registered agent a login, so `ingest_git`
refuses a live run without it. A dry run without one uses a random secret.
Changing the secret changes every author agent.

The PR claim is authored by an *orchestrator* agent, which must already be
registered. `ingest_git` takes the first of these that is set:

1. `--orchestrator-id`;
2. an `Epigraph-Orchestrator-Id: <uuid>` line in the PR body;
3. that trailer in a commit message's trailer block (the last paragraph,
   when every line of it is `Key: value` with a hyphenated key or one of
   `Fixes`, `Closes`, `Resolves`, `Refs`, `References`, `Cc`, `Link` and
   `Bug`), oldest commit first;
4. `EPIGRAPH_DEFAULT_ORCHESTRATOR_ID`.

The reconciler reads a TOML file. Every key is optional and has a default
(`repos` defaults to none):

```toml
repos = ["epigraph-io/epigraph"]           # slugs to watch
endpoint = "http://127.0.0.1:8080"         # the API ingest_git writes to
window_minutes = 240                       # overlap before the saved cursor
state_dir = "<a directory the reconciler owns>"
ingest_git_bin = "<path to the built ingest_git>"
token_file = "<a file holding an API Bearer token>"
author_key_file = "<the author key file above>"
default_orchestrator_id = "<uuid of a registered agent>"
```

The reconciler hands both values to `ingest_git` in its environment, never
on its command line, so neither shows in the process list and the token is
never logged. The token goes in as `EPIGRAPH_TOKEN`. It is read from
`token_file` on every run, or, without that key, taken from the
reconciler's own `EPIGRAPH_TOKEN`. An unreadable `token_file` fails the run
before any PR is ingested. `default_orchestrator_id` goes in as
`EPIGRAPH_DEFAULT_ORCHESTRATOR_ID`, step 4 above, so it is a fallback: a
trailer in the PR body or a commit wins over it. The reconciler does not
mint or refresh the token. Whatever writes `token_file` has to keep it
current, or the writes are refused once the token expires.

`author_key_file` (else the reconciler's own `EPIGRAPH_GIT_AUTHOR_KEY_FILE`)
is passed as `--author-key-file`; the path is not secret, the file is. A
live run without one fails before any PR is ingested. A dry run needs
neither the key file nor `token_file`.

`state_dir` also holds one `<owner>__<repo>.state.json` per repo: a cursor
(the start of the last run whose discovery succeeded) and a retry list of
PRs whose ingest failed. A run scans the PRs merged since the cursor minus
`window_minutes` (since now minus `window_minutes` on the first run) and
re-tries the retry list, so an outage longer than the window or a failed
ingest does not lose a PR. A failed PR waits 15 minutes before its next
attempt, twice as long after each further failure, at most a day. A dry run
reads the state and writes none.
A rebase-merged PR is ingested commit by commit: the reconciler matches the
PR's commits, as GitHub lists them, against main's history.

## Before the first live run

On a server where operator binding is armed
([`docs/tenancy.md`](../tenancy.md)), a claim is written only for an author
that answers to a registered human, by a caller of the same human. Two things
follow for a live run: the identity that holds the token, and every agent the
run writes as.

**The token's identity.** Set up a service client as in "Non-interactive
service filer" of [`docs/tenancy.md`](../tenancy.md):

1. Register a `service` OAuth client and mint one token for it, which creates
   its agent. Do not link that agent to a human: a linked agent loses its
   HTTP access.
2. Allow the client to write for the human with `epigraph-operator
   allow-author-binding-client`.
3. Make its agent a `writer` of the one team that is to own the history, with
   `epigraph-operator group-member add`. The human must write that team too.
4. Grant it `claims:read`, `claims:write` (the packets and the author check),
   `edges:write` (the tree and the `RESOLVED_BY` links) and `agents:write`
   (the run registers its system agent). It needs no admin scope.

**The agents the run writes as.** These are the repository's system agent, the
orchestrator and the agent of each git author of yours (a run with
`--agent-key per-author` has the git authors only). A pull request's commits by
anyone else are credited to the system agent
([outside contributors](#outside-contributors)). **So link your own authors
first**, and again after a change of the author key file, which gives every
author a new agent: a commit keeps the credit it was stored with, and linking
its author later does not move it. To see each author's public key, dry-run the
pull request with `--author-key-file`.

Before its first write a live run asks the server
about each of them (`GET /api/v1/agents/author-naming`): may this token write
as the agent, and does it write the group the agent's claims go to by default?
If the server would refuse any, the run stops, writes nothing, registers
nobody, and lists every one of them:

```
pr-ingest failed: nothing was written: 1 of the 3 agents this run writes as would be refused:
  - the repository's system agent: not registered, public_key <64 hex>: linked to no live human operator
```

The list has only the agents the run writes as. A `notice:` line before it names
the author, by public key, of each commit that would go to the system agent. If
one is yours, link that agent as well before you repeat the run.

An agent whose packets are all stored already does not stop the run, so
repeating an ingested pull request succeeds and changes nothing, whatever
has become of its authors since.

For each agent in the list, and each git author of yours, that a human of yours
runs and that is linked to nobody:

1. If it is not registered, register its key: `POST /api/v1/agents` with
   `{"public_key": "<64 hex>", "display_name": "<name>"}`. The answer has its
   agent id. (The system agent's key and every author's depend on the author
   key file, so settle that file first.)
2. Run `epigraph-operator link --agent <agent id> --operator <human's agent
   id>` on the maintenance DSN. As written it only shows what it would do.
3. Apply it with `epigraph-operator link --apply` and the same two ids. A link
   is for life: an agent is never moved to another human.

Then repeat the run. The other reasons need something else:

- **Its claims would go to a group this token's agent does not write.** Link
  the agent if it has no link. If it has one, its default, or its human's, is
  private or a team the token's agent is not in: point it at the team that owns
  the history with `epigraph-operator set-default-group`.
- **Its operator link was retired.** That is permanent, and `epigraph-operator
  link` leaves the agent retired. For an orchestrator, name another one. For a
  git author or the system agent the only way is a new author key file, which
  gives the system agent and every git author a new agent, each to be linked as
  above before the next run. Without that, a pull request with a new commit by
  the author is not ingested.
- **Its membership of its own group was revoked.** An operator took its write
  access away; it stays refused until an operator restores the membership.
- **It belongs to another human.** It cannot be linked to yours.

The reconciler logs the list and tries the pull request again after its
backoff.

### Outside contributors

An agent answers to the person who runs it, so never link an outside
contributor's agent to one of your humans. A pull request with a commit by such
an author is ingested, and that commit is credited to the repository's system
agent, which also signs it. It counts as outside when the server knows no agent
for the author's key, or knows one that is linked to no human. The run
registers no agent for a git author.

- The claim's `git_author` property says who wrote the commit: `name`, the git
  author name, and `key`, the author's public key. The key is the same for all
  of that author's commits. `name` is null when the git name holds an `@` or
  spells the author's address. A commit credited to its own author has no
  `git_author`.
- `git_author` does not hold the email. The key cannot be computed from an
  address, or turned back into one, without the author key file. It does not
  make the author anonymous: the claim names the commit, so whoever has the
  repository reads the address there, and the key then marks that author's other
  commits.
- In every pull request run, also one by your own authors alone,
  `(email withheld)` replaces email addresses in the title, the body and the text
  of every commit. It knows these spellings:
  - anyone's address in running text, also with `%40`, `&#64;`, `&commat;`, `\@`
    or a bracketed `[at]` for the `@` and `[dot]` for a dot;
  - anyone's address alone in angle brackets (`Signed-off-by: Name <address>`);
  - the addresses of the pull request's git authors, also with ` at ` or with
    spaces around the `@`, and a GitHub no-reply address with or without its
    number.

  Other spellings are kept: someone else's address with a plain ` at `, or with a
  host that has no dot, for example, or one with a hidden character in it. Read a
  pull request before you ingest it if that matters. `git@host`, a file such as
  `icon@2x.png` and a unit such as `api@blue.service` are kept too. Text stored by
  an earlier version stays as it is. A run without `--pr-ingest` stores its text
  as written and prints the authors' addresses.
- A pull request run prints no address to its error output, where an author is
  named by the git name and the public key, and the reconciler logs neither the
  title nor the body. A dry run given the author key file prints each address
  beside its key, for the operator who has to tell them apart.
- The claim's content ends with `(commit <first 12 digits of the sha>)`, so two
  contributors' commits with the same header stay two claims.
- The run prints a `notice:` line for each such commit that is not stored yet,
  before it writes anything, and the reconciler logs it, also when the run is
  refused or fails. A notice about one of your own people means an agent that is
  not linked yet.
- An agent belongs to an address, not to a person. If several people commit under
  one shared address (a common no-reply address, say), linking its agent to a
  human credits every commit stored under that address from then on to them,
  whoever wrote it.

An author with a linked agent that may not write, for one of the reasons above,
is not an outside contributor: the run is refused.

Where the binding is not armed, link your own authors too. An author the server
knows no agent for is credited to the system agent there as well, but one with
an agent that is not linked stops the run: its claims would go to its own
group, which the token's agent does not write.

The check covers the authors, not each packet. A packet can still be refused
later for its signature, for its size, for a scope the token lacks, because a link
or a membership changed during the run, or because the claim it would repeat was
retracted or replaced (see "Re-runs" below). Such a refusal comes after the first
writes, and names the commit if it is a commit's packet. A repeat of the run
stores nothing twice.

## Three worked entries

Each commit becomes one claim with the content `[type][scope] claim` (an
[outside contributor's](#outside-contributors) has the commit hash after it):

- Every item under **Evidence** or **Verification** becomes one evidence
  row. An item starts at a list marker (`- `, `* `, `+ `, `1. `), at any
  indent, so a nested bullet is an item of its own. A wrapped line with no
  list marker and no blank line before it joins the item above it. The
  trailer block (`Co-Authored-By:` and the like) is in no section.
- **Reasoning** becomes the reasoning trace.
- The type sets the methodology and the initial truth. For `feat` and `perf`
  the initial truth is 0.6 with a **Verification** section and 0.4 without.
- Confidence is 85% when all three sections are present.

To dry-run one commit, run `ingest_git --repo <clone> --dry-run --limit 1`
with that commit checked out as `HEAD`. This is captured output, trimmed to
the packet lines (the progress, `Author:`, `Date:` and `Files changed:` lines
are cut). The `fix` commit is the only commit of PR #825, used again below:

```
Packet 1: "[feat][api] refuse pgvector below 0.8.0 in epigraph-migrate"
  Hash: fc76a8c95f58
  Evidence: 1 item(s), Verification: 4 item(s)
  Methodology: extraction, confidence: 85%, initial_truth: 0.6

Packet 1: "[fix][mcp] map verify_claim, reconcile_sheaf and stage_claims to claims:read"
  Hash: 430d3816bf29
  Evidence: 5 item(s), Verification: 4 item(s)
  Methodology: deductive, confidence: 85%, initial_truth: 0.7

Packet 1: "[docs][readme,intro,deploy] state the minimum pgvector version (0.8.0)"
  Hash: 7c73e0917ae1
  Evidence: 1 item(s), Verification: 3 item(s)
  Methodology: heuristic, confidence: 85%, initial_truth: 0.4
```

The second packet is a real historical commit: `stage_claims`, which it names,
was later removed from the MCP server (backlog 90993e95).

Each commit packet carries the idempotency key `git:<full sha>`, and its
properties include `source`, `commit_hash`, `commit_type`, `scope` and `files_changed`.

## End to end: one merged PR

1. **Dry run.** `ingest_git` makes no network calls in this mode. PR #825
   was merged with a merge commit, so its own commits are `M^1..M^2`:

   ```bash
   cargo build --release --locked -p epigraph-cli --bin ingest_git
   M=d678d9f87030e659809aa0351105d4c9d1a1db8d
   BODY=$(gh pr view 825 --json body --jq .body)
   AUTHOR=$(gh pr view 825 --json author --jq .author.login)
   ./target/release/ingest_git --pr-ingest --dry-run --repo . \
     --repo-slug epigraph-io/epigraph --pr-number 825 \
     --pr-title "fix(mcp): map verify_claim, reconcile_sheaf and stage_claims to claims:read" \
     --pr-body "$BODY" \
     --merge-sha "$M" --merged-at 2026-11-14T14:51:23Z \
     --pr-author "$AUTHOR" --rev-range "$M^1..$M^2"
   #   [dry-run] repo=epigraph-io/epigraph pr=#825 commits=1 refs=References { claim_uuids: [], pr_numbers: [] }
   ```

2. **Live run (untested).** Drop `--dry-run`, add
   `--author-key-file <path>`, and export the token as
   `EPIGRAPH_TOKEN` (or pass `--token "$TOKEN"`, which puts it in the
   process list). The token comes from the `epigraph-wo` client, as in
   [quickstart step 5](01-quickstart.md#step-5--get-an-api-token). Also add
   `--orchestrator-id <uuid>` unless the PR body or a commit carries the
   trailer. The repository-node and commit packets are signed by their
   authors' keys. The PR-node packet is authored by the orchestrator agent,
   so it is signed only when you pass that agent's own Ed25519 seed (64 hex
   characters) as `--orchestrator-key-file <path>` (or
   `EPIGRAPH_ORCHESTRATOR_KEY_FILE`). The tool looks the key up with
   `GET /api/v1/agents?public_key=` before any write, and stops when no
   agent holds it or the lookup is refused. When the server does not answer
   the lookup (no answer, a 5xx, 408 or 429), it warns and goes on with an
   unsigned PR node instead. It signs the PR node only when that agent is
   the PR's orchestrator. That agent must be registered with this key as an
   ordinary Ed25519 signer (`key_kind` `ed25519`, e.g. by `POST /agents`
   with the key's public half): the submit verifier reads only such a key,
   so an agent made at OAuth sign-in (a placeholder `derived` key, for which
   no seed exists) or a `seed-derived` agent can never be signed for. Without
   the file, or for a PR whose orchestrator is another
   agent, the PR node carries an all-zero placeholder signature, and a
   server with `EPIGRAPH_REQUIRE_SIGNATURES` on refuses it. That is a known
   limit.

   This step has not been run end to end for this page. The token's
   principal is never an author of these packets: the authors are the agents
   in the table below. A server that binds authors to humans is asked about
   all of them first, and the run is refused before its first write if one may
   not write ([before the first live run](#before-the-first-live-run)).
   Where the run is allowed, the packets send no
   `visibility`, so each claim takes its author's default under
   [claim visibility controls](../tenancy/claim-visibility-controls.md)
   (team or private), and step 3 from another principal may find nothing.

   | Node | Labels | Author |
   |---|---|---|
   | repository | `source:git-history`, `node:repo`, `repo:<slug>` | one fixed system agent |
   | pull request | `source:git-history`, `node:pr`, `repo:<slug>` | the orchestrator |
   | commit | `source:git-history`, `node:commit`, `repo:<slug>` | an agent keyed by the author key file and the author's email; for an [outside contributor](#outside-contributors), the system agent |

   **Re-runs.** The packets carry the idempotency keys `repo:<slug>`,
   `pr:<slug>#<n>` and `git:<sha>`. The server stores the first response to
   each key in the database, per token principal, so a key holds across
   restarts. A re-run with the same token is answered with the first run's
   claim for every key it sends again and writes nothing for it, even when
   the packet changed: an edited PR title or body is not written. A token of
   another principal has its own keys, so its packets reach the claim
   store, which de-duplicates on content and author agent.

   A commit keeps one claim, and the credit it has, by one rule. Its packet is
   answered with an existing claim in two cases: this token has a submit record
   of it (key `git:<sha>`), or a current claim has the same author and the same
   content. A claim that only names the commit in its properties proves nothing,
   because every writer of its group can edit those. So before its first write a
   run asks the server which claims name its commits. A commit that has neither of
   the two stops the run, which writes nothing, when:

   - a current claim names it, or a claim that names it was replaced by a current
     one. This happens when another principal's token repeats a run and the author
     was linked, or the author key file changed, since; with a claim stored before
     the server kept submit records; and with a claim that is not about the commit
     at all;
   - its own claim, with its author and content, was retracted or replaced. The
     server refuses a packet for such a claim;
   - a current claim that names it, or the current one that replaced such a claim,
     waits for review or was rejected in review, whether it is the commit's own or
     not. The server refuses a packet whose text waits, and a text that a reviewer
     rejected is not stored again by a run.

   The refusal says what to do, counts the claims and lists the first ten, each
   with its author, and with its first line beside the commit's when the text is
   not the commit's. Read the claim yourself, and never confirm from a script: a
   confirmation is the only check that the claim is about the commit. Then:

   - if it is the commit's own, or a corrected version of it, run again with
     `--commit-claim <full sha>=<claim id>` (once per commit; the refusal prints
     the value). When its text is not the commit's, add
     `--commit-claim-differs <full sha>`. The commit keeps that claim. If several
     claims are listed for one commit, confirm one: two for one commit are refused.
     No record is made, so a later run needs the options again;
   - if it is not, take the commit's name out of it. The run's own token may do
     that, as a writer of the group: `PATCH /api/v1/claims/<claim id>` with
     `{"properties": {"commit_hash": null}}`. An admin of its group can retract the
     claim instead. Do neither to a claim that is the commit's: the next run
     would store a second one, or be refused by the server after its first writes;
   - if only the commit's own claim is listed, and nothing current replaced it,
     give another current claim the properties `source` = `git-history` and
     `commit_hash`, and confirm that one.

   A claim that waits for review or was rejected cannot be confirmed. Commit or
   reject the one that waits (`POST /api/v1/candidates/claims/decide`, or the MCP
   tool `decide_candidate_claims`). To store a commit whose claim was rejected all
   the same, take `commit_hash` out of the rejected claim's properties.

   One case does not stop the run: a claim that is not the commit's own and was
   replaced, but not by a current claim that this token writes. Nobody could confirm
   it, so the commit gets a claim of its own as if this one did not name it, and a
   `notice:` line says which claim was passed over. It does not say what replaced it.
   Any other claim that names the commit still counts: one that waits for review or
   was rejected stops the run beside it.

   A retracted claim that is not the commit's own stops nothing. No claim that is
   not current can be confirmed. A commit that has its own current, committed claim is not
   stopped by others that name it; a `notice:` line says which they are. The
   reconciler cannot confirm: a pull request that needs it stays on the retry list
   until someone runs it by hand. A dry run asks no server and shows none of this.
   The server looks in the groups the token's agent writes: a claim in another
   group, or one whose properties do not name the commit (they were edited, or it
   was stored for another commit with the same header), is not found, and if such a
   claim is the commit's own and not current, or waits for review, the server
   refuses the commit after the repository and PR nodes were written, with a message
   that names the commit. The PR node is not checked beforehand: when another client
   repeats a run whose PR claim is no longer current or waits for review, the server
   refuses that node.
   Two runs of one pull request at the
   same moment with tokens of different principals can still store a commit twice.
   A run without `--pr-ingest` does not ask.

   Every edge is posted with `if_not_exists`. So a re-run with the same inputs
   makes nothing new, with these exceptions:

   - a re-run with another principal's token under a different orchestrator
     makes a second PR claim and a second `repo decomposes_to PR` edge (with
     the same token, the `pr:` key answers with the first PR claim);
   - a re-run with another principal's token under a new author key file makes a
     second repository claim, because the system agent is a new one;
   - two commits by one author with the same header (`[chore][deps] bump
     lockfile`, say) become one commit claim: their `git:` keys differ, and
     the claim store de-duplicates them. An outside contributor's commits do
     not, because their content names the commit.

   The edges are `repo decomposes_to PR`, dated at the merge time, and
   `PR decomposes_to commit`, dated at the commit time. A claim UUID that the
   PR body or a commit header names directly after a resolving word (a form of
   `close`, `fix` or `resolve`, or `Resolves-Claim:`) adds
   `<that claim> RESOLVED_BY PR`, if the claim exists. A `#N` listed there
   does the same for the current claims that cite exactly `PR #N` (`PR #80`
   and `SPR #8` do not count for `#8`). `Resolves claim <uuid>, #7 and #8`
   names three; a mention (`see also #7`), a negation (`does not fix #7`) and
   `partly resolves #7` name none. The server's search is a substring match;
   all its pages are read, up to 100 current claims at a time, and the exact
   match is applied to each. A lookup that fails fails the run, which can be
   repeated.

3. **Read it back.** In an MCP session, call
   `query_claims_by_label(labels=["node:pr", "repo:epigraph-io/epigraph"])`
   to find the PR claim, then
   `get_neighborhood(node_id=<its id>, relationship="decomposes_to")` to see
   its repository and its commits.

**What just happened.** Each commit and PR is a noun-claim, and the tree
between them is verb-edges
([concepts §1](02-concepts.md#1--noun-claims-vs-verb-edges)). It has the same
`decomposes_to` shape as a document's thesis, sections, paragraphs and atoms
([§5](02-concepts.md#5--hierarchical-extraction)). Each node is keyed by its
content and its author agent ([§2](02-concepts.md#2--agents-and-signing)), so a
re-run finds the same node again instead of making a new one.

## Change log

Newest first.

- 2026-12-27 (backlog d24e7189): a claim that names a commit and waits for
  review, or was rejected, stops the run before its first write, and cannot be
  confirmed; see "Re-runs".

- 2026-12-27 (backlog 95e46610): a commit by an outside contributor no longer
  stops its pull request. It is credited to the repository's system agent, with
  the git author as a property; see "Outside contributors". A commit that has a
  claim is not stored a second time under another author or token: the run
  repeats it or stops, and `--commit-claim` confirms a claim; see "Re-runs". A
  pull request run takes email addresses out of what it stores and prints. A
  dry run given the author key file prints each author's public key. This
  `ingest_git` needs an API server at least as new: with an older one it
  refuses the run and writes nothing.

- 2026-12-25 (backlog 95e46610): a live run checks every agent it writes as
  before its first write and names those the server would refuse, for the
  author or for the group its claims go to; "Before the first live run" has the
  setup steps and what to do for each reason.

- 2026-12-23: only a claim or PR number listed after a resolving word is
  linked with `RESOLVED_BY` (every mention was before), and all the claims that
  cite a PR are found, not only those among the first 25 matches.

- 2026-12-05 (backlog 7d9e60c6): `--orchestrator-key-file` (and the
  reconciler's `orchestrator_key_file` / `EPIGRAPH_ORCHESTRATOR_KEY_FILE`)
  signs the PR node with the orchestrator's own key, so the PR node passes
  a server that requires packet signatures when the PR's orchestrator is
  that key's agent.

- 2026-11-26 (backlog 39dfef78): the reconciler keeps a per-repo cursor and a
  retry list in `state_dir`, so an outage longer than the window or a failed
  ingest no longer loses a PR (failed PRs are retried with a backoff of up
  to a day), and it ingests every commit of a rebase-merged PR instead of
  only the last.

- 2026-11-15 (review of backlog 7d9e60c6): a live run needs the author key
  file, which keys every author agent; the bare email-derived key was
  computable by anyone. A dry run reads neither the key file nor the token.
  A trailer key is hyphenated or a listed single word. `SPR #8` no longer
  counts as `PR #8`. Nested bullets are described as the code parses them.

- 2026-11-15 (backlog 7d9e60c6): the tool's defects that this page
  described are fixed. A commit's orchestrator trailer is read (step 3 of
  the resolution order). The reconciler passes the token and the default
  orchestrator in the environment, so the default is a fallback. `#N`
  matches the exact PR number. Wrapped bullets and trailer lines no longer
  make extra evidence rows, so the worked entries were re-counted.

- 2026-11-14 (review of backlog 2c2b335d): the worked `feat` and `fix`
  entries are now commits on `main`; step 2 is marked untested and says why
  the live write can be refused; re-runs are described by the dedup that
  survives a restart, with its two exceptions; the `feat`/`perf` truth
  depends on **Verification**.
- 2026-11-14 (backlog 2c2b335d): first version. It is a domain instantiation
  recipe for `ingest_git --pr-ingest`, in place of the transcripts that the
  onboarding spec planned for this number.

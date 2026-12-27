# scripts/

Operational scripts for the live EpiGraph deployment. Not part of the
build; invoked manually or by the deployment's scheduled maintenance tasks
(a host scheduler of your choice; `docs/deploy.md` step 10 lists the jobs).

## Dependencies and database

The Python packages these scripts import (psycopg2, numpy, scikit-learn,
umap-learn, requests, httpx, networkx) are pinned, with hashes, in
`scripts/requirements.txt`. It is compiled from `scripts/requirements.in`
against `tests/requirements-ci.txt`, the file the CI `python` job installs and
tests them against, so every version and hash in it equals the CI one
(`tests/ci/test_requirements_locked.py` fails otherwise; the `.in` header says
how to recompile). Install it into a virtual environment on the host that runs
them, before the first run:

```bash
python3 -m venv .venv
.venv/bin/pip install --require-hashes --only-binary :all: -r scripts/requirements.txt
```

No script installs a package at run time: a missing one is an `ImportError`
naming this file.

A script that opens a database connection has no built-in DSN: it connects on
`--database-url`, else `MAINTENANCE_DATABASE_URL`, else `DATABASE_URL`, and
refuses to start with none of them (`scripts/maintenance_dsn.py`). A run that
writes also refuses a login that row-level security narrows
(`maintenance_dsn.require_maintenance_session`): a new script that writes calls
it right after connecting, and `warn_unless_maintenance_session` in a mode that
writes nothing. Five scripts differ:

- `subcluster_outliers.py` is read-only and deliberately stays off the
  maintenance login: `--database-url` or `DATABASE_URL` only. Give it a
  read-only login; nothing enforces that.
- `screen_public_claims.py` is read-only (its session is set read-only) and
  takes `--database-url` only (required; not read from the environment). Give
  it a read-only login, and leave the password out of the DSN: a command line
  is visible to other users of the host and lands in shell history, while
  libpq still reads `~/.pgpass` (or the file `PGPASSFILE` names).
- `lib/tiered_enrichment.py --claim-id` takes `--database-url` only (not from
  the environment), so a privileged `DATABASE_URL` exported for another job is
  never used for it.
- `schema_diff.py` reads two databases, `SCHEMA_DIFF_TARGET_DSN` and
  `SCHEMA_DIFF_REFERENCE_DSN`, from the environment only, in read-only
  sessions ("Check the schema, not only the ledger" in `docs/deploy.md`).
- `run_assessment_worker.py` has no `--database-url`: it reads on
  `DATABASE_URL` and writes on `MAINTENANCE_DATABASE_URL`, else
  `DATABASE_ADMIN_URL`, and exits at startup unless both sides are set. Which jobs to schedule, and with what
role and cadence, is in `docs/deploy.md`, "Step 10 — Schedule the maintenance
jobs" (the theme pipeline is there too).

## screen_public_claims.py

Screens every public claim, current or superseded (the guest claim card reads
a claim by id whatever its `is_current`), for text that should not be readable
without a login, before guest reads are turned on: long verbatim text (content
over 300 characters, or a quoted span of more than 40 words), internal
identifiers (full UUIDs, internal host names and private addresses,
home-directory and `*-private/` paths, operator-listed markers and private
group names) and personal data (e-mail addresses, phone numbers, street
addresses). It writes one JSON line per flagged claim (`{"claim_id",
"is_current", "reasons"}`), optionally the flagged ids in the format `epigraph-operator
restrict-claims --claims-file` reads, and per-reason counts on stderr. It never
prints a claim's text, a matched term or the DSN.

The private group names and markers come from files the operator supplies (one
per line, `#` comments); none is built in, because that list is itself private.
Both flags are required (an empty file is allowed): list every private
directory and project name in the markers file, since the built-in path rule
only knows home directories and a `*-private/` directory.

Not screened: credentials or connection strings, IPv6 addresses, UUIDs written
without dashes, and the guest card's `sources` (document key and title).

```bash
python3 scripts/screen_public_claims.py --database-url "$READONLY_DSN" \
    --private-groups groups.txt --private-markers markers.txt \
    --out hits.jsonl --claims-file-out restrict-candidates.txt
```

Review the hits, make the ones that should not be public private with
`restrict-claims`, and only then turn guest reads on.

## audit_claims_content_hash_agent.py

Audits the drifted `uq_claims_content_hash_agent` constraint (migration 013)
on a live database: reports whether `_sqlx_migrations` claims 013 applied,
whether the constraint actually exists, and how many rows block each candidate
constraint shape (full `UNIQUE (content_hash, agent_id)` vs partial
`... WHERE is_current`).

Read-only by default. **Never deletes claims** — 14 of the FKs referencing
`claims.id` are `ON DELETE CASCADE` (`evidence`, `reasoning_traces`,
`mass_functions`, `triples`, …), so choosing a survivor per duplicate group is
an owner decision, not a mechanical one.

```bash
python3 scripts/audit_claims_content_hash_agent.py            # report
python3 scripts/audit_claims_content_hash_agent.py --json     # machine-readable

# Adds the partial unique index; refuses (exit 1) unless zero rows violate it.
# Not `full`: migrations/README.md, "Do not re-add the full constraint".
python3 scripts/audit_claims_content_hash_agent.py --apply-constraint partial
```

`--apply-constraint` needs the owner of `claims` on a login row-level security
does not narrow, and refuses one that would count only a subset of the
duplicates.

This is the **S2 content-hash-keyed** gate referenced below — distinct from
`fuzzy_dedup_claims.py`'s S3 semantic layer.

## fuzzy_dedup_claims.py

Cross-agent **semantic** dedup of the `claims` table, driven by a
precomputed embedding-similarity snapshot from
`epigraph-gui/public/semantic-dedup.json`.

**Marks** each duplicate through the API, `POST /api/v1/claims/{dup}/dedup
{"canonical_id": ...}`, the same act as MCP `mark_duplicate`: the duplicate is
retired (`supersedes = canonical`, `is_current = false`, both embeddings
nulled), gets its `same_as` identity edge carrying `properties.dedup` (so
`unmark_duplicate` can reverse it), and the administrative cascade moves its
evidence, edges and mass functions onto the canonical with a revert record. The database connection is read-only; it
only picks canonicals and skips retired members.

Until 2026-10 the script marked with its own SQL (a raw `UPDATE claims` plus
lossy re-pointing) and wrote no identity edge (rows carrying
`properties->>'deduped_by' = 'fuzzy_dedup_claims'`). Once an operator's
`backfill_dedup_identity_edges --apply` (epigraph-cli, dry run by default) has
written the edge they are ordinary dedup records: `unmark_duplicate` makes the claim current again and restores nothing (that
SQL kept no repair record; the answer says `legacy_mark`). A legacy mark the
backfill cannot reconstruct is refused with the reason. An un-marked legacy
claim keeps its `deduped` label; the script treats that label as a mark only
while the claim is retired.

`--execute` needs a bearer token (`--token` or `EPIGRAPH_TOKEN`) and refuses to
start without one; `EPIGRAPH_API_BASE` (or `--api-base`) names the API. The
endpoint needs the `claims:write` scope and write authority over both claims,
so a cross-agent cluster needs a token that also carries `claims:admin`. A
refused mark, or a request that got no HTTP answer, is reported with its
status and the run exits 1; the cluster's other marks still count.

A member that is not current, or already carries a `supersedes` pointer, is
never the canonical; as a duplicate it is skipped and reported as
`duplicates_skipped_already_superseded` (also when it is the cluster's only
other member), unless it is already marked onto this cluster's canonical by an
earlier run, which is passed over silently.

A snapshot group is a connected component, so two of its members may be linked
only through others. Each member's own embedding is therefore compared with the
chosen canonical's, at the snapshot's `threshold`; one that is not that close,
or cannot be compared, stays current and is reported as
`duplicates_skipped_not_similar`.

Right before each mark the script reads both claims again and marks only when
both are public and current, whatever the snapshot says. A pair that is not
public is left alone and reported as `duplicates_skipped_not_public`. The
snapshot must be built by this version of `compute_semantic_dedup.py` before
`--execute`.

This is the **S3 fuzzy** layer. It is *not* the S2 content-hash-keyed
backfill that gates migration 107 (`UNIQUE (content_hash, agent_id)`).
Different problems, different keys; both are needed eventually.

```bash
# Inspect what would change against a freshly synced snapshot:
python3 scripts/fuzzy_dedup_claims.py --input <path-to>/semantic-dedup.json --verbose

# Mark a small batch first:
EPIGRAPH_TOKEN=... python3 scripts/fuzzy_dedup_claims.py --input semantic-dedup.json --execute --limit 50

# Full run:
EPIGRAPH_TOKEN=... python3 scripts/fuzzy_dedup_claims.py --input semantic-dedup.json --execute
```

Each duplicate is one request. A refused one is reported in the summary; the
rest of the run continues.

## compute_semantic_dedup.py

Regenerates `epigraph-gui/public/semantic-dedup.json` — the offline
embedding-similarity snapshot the GUI uses to collapse semantically
equivalent claims at viz time, and that `fuzzy_dedup_claims.py`
consumes for backend dedup.

The snapshot holds public claims only.

Walks every embedded public claim, pulls its top-k nearest public neighbours via the
`idx_claims_embedding_hnsw` HNSW index (an iterative scan, which needs
pgvector 0.8.0 or later), filters to cosine
similarity ≥ threshold, builds connected components via union-find,
and writes the snapshot atomically.

```bash
# Full refresh (--output is required):
python3 scripts/compute_semantic_dedup.py --output semantic-dedup.json

# Tighter threshold + larger k:
python3 scripts/compute_semantic_dedup.py --threshold 0.92 --top-k 10 --output semantic-dedup.json

# Smoke test on a slice, alternative output:
python3 scripts/compute_semantic_dedup.py --limit 5000 --output /tmp/quick.json
```

Reproduces the JSON shape consumers read (`threshold`, `top_k`, `computed_at`,
`n_claims`, `n_groups_with_dupes`, `n_dup_claims`, `groups[]`) and adds
`n_short_walks`: the claims whose neighbour search ended at its bound. That
count is a hint, not a measure of what was missed: most of those claims may have
no duplicate, and a search that is not counted can still have passed over one.

Throughput is ~20 claims/sec at HNSW defaults — full 389k corpus runs
in 5–6 h. Read-only against the database.

## backfill_source_strength.py

A read-only report of the `mass_functions` rows whose `source_strength` is
NULL. It used to fill them; it writes nothing now, because no NULL row can be
shown to need a value. Retracted, `class_weight_baked` and typed rows are
counted. The rest are `undecidable`: `submit_ds_evidence` stores NULL on
purpose, and the evidence auto-wire's rows from before the column was filled
already carry the evidence weight in their masses, so a strength written now
would apply it twice.

```bash
# Counts per class and per label, and the first undecidable rows:
python3 scripts/backfill_source_strength.py

# All undecidable rows (id, claim, label) to a file:
python3 scripts/backfill_source_strength.py --undecidable-out rows.tsv
```

## recall_route_ab.py

Replays a query set through two retrieval arms over the HTTP API and prints one
JSON report: page overlap, latency (median and p95) and, for `route=auto`, how
often the theme leg ran and what it added. It answers two open questions:
whether recall's default route should change (backlog a47df8ed), and how far
`/api/v1/search/semantic` and `/api/v1/recall` differ (backlog 29b93cd6).

```bash
export EPIGRAPH_API_BASE=http://<staging-host>:<port>
export EPIGRAPH_TOKEN=...                        # claims:read, not elevated

# similarity against auto, over a stored query set
python3 scripts/recall_route_ab.py --queries stored.jsonl

# recall against semantic search, over the committed query set; min_truth 0
# because semantic search has no belief gate
python3 scripts/recall_route_ab.py --queries scripts/recall_compare_queries.txt \
  --candidate semantic --min-truth 0
```

Set `EPIGRAPH_API_BASE`: unset, it falls back to `http://127.0.0.1:8080`, which
on a production host is the production API.

Run it on staging: each recall call writes a `recall_events` row with the query
text (two per recall arm and query), so a replay also skews any count taken
from that table afterwards. The server needs its real embedder; without one
every query lands in `no_dense_leg` and the run exits 1. A 429 is waited out.
The report names a query by its line number only, but a stored query set is
other people's query text: keep the file out of the repository. For `auto`,
read `theme_leg_fired`, not the overall mean (the script's docstring says why).
Its `share` is also the only true measure of how often recall pages are sparse:
`recall_events` records the claims returned after `min_truth`, and not the best
similarity, which is the other half of the server's sparse test.

`stored.jsonl` is one `{"query", "limit"}` object per line. On a database whose
`recall_events` you may read, this selects the calls `auto` could serve (it is
refused with tags, an agent, a theme or an offset), one row per distinct query:

```sql
SELECT json_build_object('query', query_text, 'limit', max((params->>'limit')::int))
FROM recall_events
WHERE tool = 'recall' AND created_at >= now() - interval '30 days'
  AND query_embedding_hash IS NOT NULL
  AND coalesce(jsonb_array_length(params->'tags'), 0) = 0
  AND params->>'agent_filter' IS NULL AND params->>'theme_id' IS NULL
  AND coalesce((params->>'offset')::int, 0) = 0
GROUP BY query_text ORDER BY md5(query_text) LIMIT 300;
```

## git_ingest_reconciler.py

Server-side git-ingest reconciler (Plan 3). Discovers newly-merged PRs
across configured repos (read-only GitHub access via the `gh` CLI) and
runs `ingest_git --pr-ingest` against the localhost EpiGraph API for
each — continuous, cross-repo, idempotent commit ingestion with no
external CI and no write-token spray. Stdlib-only; idempotent (Plan
2.5), so it is safe to run repeatedly on a cron. Per repo it keeps a
cursor and a retry list in `<state_dir>/<owner>__<repo>.state.json`: a run
scans the PRs merged since `cursor - window_minutes` and re-tries every
PR whose ingest failed (after a backoff of 15 minutes, doubling per failure,
at most a day), so neither an outage longer than the window nor a failed
ingest loses a PR. A rebase-merged PR is ingested commit by commit
(its range is matched against the PR commits API).

**Auth:** set `EPIGRAPH_GIT_INGEST_GITHUB_PAT` to a *read-only* PAT
(injected as `GH_TOKEN` for the `gh` subprocesses), or leave it unset to
fall back to the host's own `gh auth` token. Writes go to the localhost
API, not GitHub — **no GitHub write scope is ever used**.

**Identities:** where operator binding is armed, the token's service client,
the system agent, the orchestrator and your own git authors need a one-time
setup first. A PR with an agent the server would refuse fails before it writes
anything, and the log lists those agents and why. A commit by an author with no
linked agent is credited to the system agent for good; the log names each new
one (`notice:`), also when the PR is refused. Install the API server first, then
this script, then `ingest_git`.
See "Before the first live run" in
[`docs/intro/03-walkthroughs.md`](../docs/intro/03-walkthroughs.md).

**Install:**

```bash
# 1. Copy the template into the state dir and edit it (repos, endpoint, bin path):
sudo mkdir -p /var/lib/epigraph-git-ingest
sudo cp scripts/git_ingest_reconciler.config.example.toml \
        /var/lib/epigraph-git-ingest/config.toml
sudo $EDITOR /var/lib/epigraph-git-ingest/config.toml

# 2. Build the ingester this config points at (or use the deployed release path):
cargo build --bin ingest_git   # → .cargo-target/debug/ingest_git

# 3. Dry-run first (no API writes; proves discovery + range + argv end to end):
EPIGRAPH_GIT_INGEST_GITHUB_PAT=ghp_readonly... \
  python3 scripts/git_ingest_reconciler.py \
    --config /var/lib/epigraph-git-ingest/config.toml --dry-run
```

**Cron** (every 15 min; a `fcntl` lock in `state_dir/.lock` prevents
overlapping runs):

```
*/15 * * * *  EPIGRAPH_GIT_INGEST_GITHUB_PAT=... /usr/bin/python3 <checkout>/scripts/git_ingest_reconciler.py --config /var/lib/epigraph-git-ingest/config.toml >> /var/log/git-ingest.log 2>&1
```

**Hard rule — do NOT enable the cron until Plan 2.5 is in prod**
(`dev → main` merge + redeploy of the `ingest_git --pr-ingest`
find-or-create / idempotency path). Until then, run the reconciler
**only with `--dry-run`**. Enabling the live cron against a server that
predates Plan 2.5 risks duplicate or malformed claim writes.


## check_sensitive.py (pre-commit sensitive-data check)

epigraph is a public repository. The `secrets` CI job (gitleaks) catches
credentials; this check catches the other class of leak: infrastructure
identifiers and organisation-specific names. A `pre-commit` hook (and a
`pre-merge-commit` hook, which git runs instead when `git merge` records a
merge commit) runs `scripts/check_sensitive.py` over the **staged** content and
file paths of each commit and blocks it on:

- AWS resource ids (`i-`, `vol-`, `sg-`, `vpc-`, ... with 8 or 17 hex digits),
  EC2 public/private hostnames (`ec2-A-B-C-D...`, `ip-A-B-C-D...`) and the
  account id inside an ARN or a private ECR registry host. These rules are
  built in and always on. A bare 12-digit account id is NOT matched (too many
  false positives); list account ids in the local file if they must be caught.
- Org-specific terms and regexes from `.check_sensitive_local.yaml` at the
  checkout root. That file is **gitignored** because the list of terms is
  itself sensitive; `.check_sensitive_local.example.yaml` is the committed
  template (placeholders only). Linked worktrees use the main checkout's copy.
  Local entries starting with `example-` are template placeholders and are
  ignored. The template gets no exemption: a real term typed into it blocks
  the commit like anywhere else.

The hooks are opt-in per clone. Install them from a checkout you trust (main):

```bash
bash scripts/install-sensitive-hooks.sh
cp .check_sensitive_local.example.yaml .check_sensitive_local.yaml   # then edit
```

The installer writes both hooks into the clone's own hooks directory
(`.git/hooks`, shared by linked worktrees), outside the working tree, and they
run `scripts/check_sensitive.py` from the blob at a **trusted ref**, never from
the working tree: `refs/remotes/origin/main` by default. To use another branch,
`git config epigraph.sensitiveHookRef <branch>` and re-run the installer, which
expands it to a full refname; the hooks accept only full names under
`refs/remotes/` or `refs/heads/`, because a short name such as `origin/main` can
be shadowed by a tag or branch of that name (fetching a fork's remote brings its
tags). The blob runs under `python3 -I` from a private temp directory, so no
module planted in a shared temp directory or named by `PYTHON*` variables is
imported in its place. A scanner change therefore takes effect once it is
reviewed and merged (and fetched); a missing ref or blob, or a ref that is not
a full branch name, blocks the commit (exit 2). Re-run the installer after
updating it; it never overwrites a hook it did not write.

**Do not use `git config core.hooksPath .githooks`** (the setup this section
used to document), and do not enable any in-tree hooks path in a clone you use
to review contributor branches. With it, git runs whatever `.githooks/` the
CHECKED-OUT branch holds, and those hooks ran that branch's
`scripts/check_sensitive.py`: checking out a contributor's pull request and then
committing or merging there would execute its code with your privileges and
credentials before anyone had reviewed it. The files in `.githooks/` are now
stubs that block every commit with migration instructions, and the installer
removes a `core.hooksPath` set in the clone's config (it stops if one is set
globally, where it cannot). A branch can still ship its own `.githooks/`, so
the stubs are a reminder, not a control: the fix is to unset the option.

Without the local file, or with one that lists no terms or patterns, the hook
warns and applies the generic rules only; a local file it cannot parse blocks
the commit (exit 2). Findings print `path:line` and the rule or entry number,
never the matched text; a path that itself matches is shown as
`<path redacted, blob <id>>` (find it with `git ls-files -s`). Audit the whole
tracked tree with `python3 scripts/check_sensitive.py --all-files`, and clean up
its hits before enabling the hook: it scans whole staged files, so any commit
touching a file that already contains a listed term is blocked.

`scripts/tests/test_check_sensitive.py` drives real `git commit`s through the
installed hooks in throwaway repositories (including a checked-out branch whose
scanner and `.githooks/` try to run their own code), and its last test runs the
`--all-files` audit
over this checkout. It runs in the CI `python` job with the generic rules only
(no local list exists there).

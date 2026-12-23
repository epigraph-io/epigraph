# Memory benchmark: scratch EpiGraph

Backlog 50e6adfc (split 1/3 of 87d83017). The memory benchmark drives
EpiGraph through its HTTP API. It needs a running API that it can fill and
then throw away. It must never run against a deployment's database.
`scratch-db.sh` provides one.

```bash
# Build the three binaries, start a throwaway API, and read its address and token.
eval "$(experiments/memory-bench/scratch-db.sh up --build)"
curl -s "$EPIGRAPH_BENCH_BASE_URL/health"
curl -s -H "Authorization: Bearer $EPIGRAPH_BENCH_TOKEN" "$EPIGRAPH_BENCH_BASE_URL/api/v1/claims"
# ... run the benchmark ...
experiments/memory-bench/scratch-db.sh teardown "$MEMBENCH_STATE_DIR"
```

`up` does the following:

1. Creates the database `epigraph_membench_<12 hex>`, either in a new
   pgvector container (`--docker`, the default) or on an existing throwaway
   cluster (`--cluster <superuser DSN>`). The DSN's user must be the
   superuser named `epigraph`, as for any fresh migrate: migration 077 grants
   default privileges `FOR ROLE epigraph`, the migration runner. The
   container `--docker` starts uses that name.
2. Migrates it to head with `epigraph-migrate`.
3. Provisions the canonical OAuth clients with `bootstrap_clients`.
4. Starts `server` on a kernel-chosen `127.0.0.1` port. The server connects
   as a login of its own that is a member of `epigraph_app`, with no
   superuser and no BYPASSRLS, so row-level security applies as it does in a
   deployment.
5. Mints an `epigraph-admin` token with the `client_credentials` grant and
   checks it with an authenticated `GET /api/v1/claims`.

It prints `MEMBENCH_STATE_DIR`, `EPIGRAPH_BENCH_BASE_URL` and
`EPIGRAPH_BENCH_TOKEN` on stdout. `<state dir>/bench.env` (mode 0600) also
holds the admin client's id and secret, for minting a new token when the
first one expires. If any step fails, `up` removes what it had created.

`teardown <state dir>` does the following:

1. Stops the server PID it recorded, after checking that the PID still runs
   the server binary and that its environment carries this run's nonce
   (`MEMBENCH_NONCE`), so a recycled PID held by another run's server is
   never signalled.
2. Removes the container, or drops the database and the login role.
3. Removes the state directory.

## Why it cannot reach a real database

- `--cluster` accepts only a `postgres://user:password@<loopback>:<port>/<db>`
  DSN with an explicit port that is not 5432. Port 5432 is the libpq default,
  and it is where a production cluster listens on a host that runs one. The
  port must be plain decimal with no leading zero (libpq reads `05432` as
  5432), and the user and password must not be percent-encoded.
- The benchmark database's DSN is never taken from the caller. It is built
  from the name the script generated. `CREATE DATABASE` has no
  `IF NOT EXISTS`, so the database the script marks is always one it created.
- Each child runs under `env -i` with an allowlist. An exported
  `DATABASE_URL`, `MIGRATION_DATABASE_URL`, `MAINTENANCE_DATABASE_URL` or
  `PG*` variable therefore cannot redirect it. Each binary reads one of these
  before the DSN it is given.
- Each child runs in the state directory, which holds an empty `.env`. The
  server and `bootstrap_clients` call `dotenvy::dotenv()`, which searches the
  working directory and then every parent up to `/` and loads the first
  `.env` it finds. Without the empty file, a `.env` planted in `/tmp` (the
  default state root, writable by every local user) or a checkout's `.env`
  would refill the variables `env -i` cleared. A child is refused in a
  directory without that empty file.
- No secret is put on a command line, where `ps` shows it to every local
  user. SQL goes to `psql` on stdin, passwords reach `psql` and `docker` by
  environment, the DSN reaches `bootstrap_clients` by environment, and `curl`
  reads the token request and the bearer header on stdin.
- `teardown` parses the state file and does not source it. It refuses (exit
  2) any value that does not have the shape `up` writes. It drops a database
  or role only when that object carries the run's nonce in its
  `COMMENT ON DATABASE` / `COMMENT ON ROLE`. It removes a container only when
  the container carries the run's nonce as a label. In `--cluster` mode it
  leaves the cluster-wide roles the migrations create (`epigraph_app`,
  `epigraph_maintenance`, `epigraph_seed`), which other databases on that
  cluster share.

`test-scratch-db.sh` checks these rules offline, with stub binaries (the
stubs emulate dotenv's upward search, and a stub `docker` covers the
`--docker` path), and CI runs it. It cannot show that the real binaries start; for that, run `up` and
`teardown` against a real cluster.

Environment (optional):
- `MEMBENCH_STATE_ROOT`: where the state directory goes. Default
  `${TMPDIR:-/tmp}`.
- `MEMBENCH_PG_IMAGE`: the container image. Default `pgvector/pgvector:pg16`.
- `OPENAI_API_KEY`: passed to the server, for embeddings. Without it, no
  claim gets an embedding and semantic search returns no hits (see the
  adapter's limits below).

Binaries: `--bin-dir <dir>`, otherwise `${CARGO_TARGET_DIR:-target}/debug`.

## The EpiGraph adapter (backlog f571353e)

`epigraph_adapter.py` connects EpiGraph to
[memory-benchmark-harness](https://github.com/dl1683/memory-benchmark-harness)
as a CommandAdapter. For each event, the harness starts the adapter command
with the request JSON on stdin and reads the response JSON from stdout. The
adapter uses only the scratch API's HTTP routes.
`bench-config.json` pins:
- the harness repository and commit;
- the benchmark, AMA-Bench, as a smoke subset of 2 episodes with at most 3
  questions each;
- the recall size `k`;
- the LLM model;
- a seed (recorded only; see below);
- the two token scopes.

```bash
eval "$(experiments/memory-bench/scratch-db.sh up --build)"
git clone https://github.com/dl1683/memory-benchmark-harness <harness dir>
git -C <harness dir> checkout <the commit bench-config.json pins>
(cd <harness dir> && uv venv && uv pip install -e ".[datasets]")
python3 experiments/memory-bench/epigraph_adapter.py init \
  --config experiments/memory-bench/bench-config.json \
  --state-dir "$MEMBENCH_STATE_DIR" --bench-env "$MEMBENCH_STATE_DIR/bench.env"
python3 experiments/memory-bench/epigraph_adapter.py run \
  --config experiments/memory-bench/bench-config.json \
  --state-dir "$MEMBENCH_STATE_DIR" --harness-dir <harness dir> --out <dir>/score.json
experiments/memory-bench/scratch-db.sh teardown "$MEMBENCH_STATE_DIR"
```

`init` does the following, refusing an API that is not on loopback:
1. Mints a write token (`claims:read claims:write groups:write`) from the
   admin client in `bench.env`.
2. Creates a keyed bench group of kind `team`, whose only member is the
   bench agent.
3. Mints the answer-phase token with `claims:read` only.
4. Checks that this token was granted no write scope and that a claim write
   with it is refused. If it was not refused, `init` fails.

The tokens go into `<state dir>/adapter-state.json` (mode 0600).

The events work as follows:
- **observe**: writes the finished turn (question and ground-truth answer)
  as one claim in the bench group, with the write token.
- **answer**: makes one `POST /api/v1/search/semantic`, which over-fetches
  `recall.overfetch` hits and keeps the first `k` from this scenario, and
  one LLM call (`claude -p` with the pinned model, no tools and no MCP
  server). It uses only the read-only token, through a client that can send
  only GETs and that one POST. It reads the visible claim count before and
  after, and fails the event if the count changed.
- The harness has no seed event, and AMA-Bench's memory is the agent
  trajectory in each request's `seed_context`. So a scenario's first
  answer event first writes the task and one claim per trajectory step with
  the write token. Only then does the read-only answer phase start.
  `memories_from_seed` is the one place that knows a benchmark's seed
  shape.

`run` does the following:
1. Refuses a harness checkout that is not at the pinned commit.
2. Runs `memorybench run` at concurrency 1 with this adapter and writes the
   harness's score JSON to `--out`.
3. Writes `<out>.epigraph.json`, which holds:
   - the pins;
   - the number of answer events;
   - the claims each answer phase added, which must be 0;
   - the claims the seed and observe phases created;
   - the change in the visible claim count over the run.

`no_answer_phase_writes` is true only when every answer phase was measured
(an event that failed before its second count is unmeasured), the answer
phases added nothing, AND the claim count grew by exactly the seed and
observe writes. The last condition also catches a count that cannot see the
bench group's claims: the per-event counts would then read 0 and 0. If it is
false, `run` exits 1.

Limits:
- **Loopback is not proof of a scratch API.** `init` refuses a non-loopback
  `EPIGRAPH_BENCH_BASE_URL`, but a deployment reached through a reverse
  proxy on the same host is also on loopback. What keeps the bench off a
  deployment is that `bench.env`'s client credentials exist only in the
  scratch database `scratch-db.sh` created: never point `--bench-env` at
  credentials from anywhere else.
- **Recall needs an embedder.** Without `OPENAI_API_KEY` the server embeds
  a query with a deterministic mock vector but stores no embedding on a
  claim write: only the OpenAI provider owns the claim embedding column (a
  Jina key does not help, and `scratch-db.sh` does not pass one on). So `claims.embedding` stays empty, semantic search
  returns no hits, and every answer is given "(none)" as its memories. The
  score then measures nothing.
- **Scenario isolation.** Every scenario shares one group, and the
  semantic-search route has no group or label filter. So isolation comes
  from a per-run, per-scenario marker at the start of each claim, plus the
  over-fetch. A scenario with fewer than `k` marked hits in the over-fetch
  window gets fewer memories.
- **Seed.** The seed is recorded in the audit. Neither the harness nor
  `claude -p` takes a sampling seed, so it does not make the LLM
  deterministic.
- **Model id.** The pinned model id is the one the repository's theme
  labeller already uses with `claude -p`.

Tests (offline: a fake API that enforces the real routes' scopes, a fake LLM
and a fake harness that drives the adapter as the harness's CommandAdapter
does):

```bash
python3 -m unittest discover -s experiments/memory-bench/tests
```

## The LoCoMo arm (backlog de5060cf)

`locomo/locomo_arm.py` runs [LoCoMo](https://github.com/snap-research/locomo)
(long two-person conversations with question/answer pairs) over the same
adapter. It does not go through memory-benchmark-harness: it drives the
adapter's own state, writes and answer phase, and scores with LoCoMo's rules.
`locomo/locomo-config.json` pins:
- the dataset file (`data/locomo10.json` at a fixed commit, with its sha256);
- the sample: 1 conversation and up to 3 questions per category, drawn with a
  fixed seed;
- `k` and the over-fetch;
- the answer model (the adapter's) and the judge model.

```bash
L=experiments/memory-bench/locomo
eval "$(experiments/memory-bench/scratch-db.sh up --build)"
python3 $L/locomo_arm.py fetch --config $L/locomo-config.json --out <dir>/locomo10.json
python3 experiments/memory-bench/epigraph_adapter.py init --config $L/locomo-config.json \
  --state-dir "$MEMBENCH_STATE_DIR" --bench-env "$MEMBENCH_STATE_DIR/bench.env"
python3 $L/locomo_arm.py run --config $L/locomo-config.json \
  --state-dir "$MEMBENCH_STATE_DIR" --data <dir>/locomo10.json --out-dir <dir>/run
experiments/memory-bench/scratch-db.sh teardown "$MEMBENCH_STATE_DIR"
```

`fetch` downloads the pinned file at run time and refuses it unless its
sha256 matches. `run` refuses a `--data` file with another sha256. The
dataset is CC BY-NC 4.0, so it is never committed. The tests use a synthetic
conversation in its shape.

The phases (`--phases`, default all four) work as follows:
- **observe**: writes every dialog line of each selected conversation as one
  claim in the bench group, with the write token. The claim reads
  `[<line id>] <session date and time> | <speaker>: <text>`, plus the photo
  caption when there is one. The line id keeps two identical lines (two
  "Thanks!") as two claims under the write's `if_not_exists`.
- **answer**: for each sampled question, the adapter's `answer_phase`, as for
  AMA-Bench: one recall and one LLM call with the `claims:read` token, the
  claim count read before and after, and a change stops the run (exit 1,
  the remaining questions unanswered). The
  prompt asks for the answer only, and for the reply "Not mentioned in the
  conversation." when the memories do not hold it.
- **judge**: one call per answer to a blind judge (`locomo/locomo_judge.py`,
  rubric `locomo-judge-v1`). It sees the question, the gold answer and the
  response, never the memories. For a category-5 (adversarial) question it
  sees the dataset's distractor as the wrong answer. A reply that is not one
  JSON object with one grade (`correct`, `partially` or `wrong`) is retried
  once, then left unjudged, and `run` exits 1.
- **score**: computes LoCoMo's token F1 for each answer (`locomo/locomo_scoring.py`):
  - categories 2, 3 and 4: token F1, with the gold cut at the first `;`
    for category 3;
  - category 1: the per-part F1 over `,`-separated parts;
  - category 5: 1 when the answer says "not mentioned" or "no information
    available".

  Tokens are stemmed as LoCoMo's script stems them: `locomo/porter_stemmer.py`
  is NLTK's default-mode Porter stemmer, ported, so the scoring needs no
  dependency.

Every phase resumes: questions already in `answers.jsonl` or `judge.jsonl`
are skipped.

`<out-dir>` then holds:
- `answers.jsonl`, one row per question: the prediction, the line ids
  recalled, and the model;
- `judge.jsonl`, one grade per question;
- `scores.jsonl`, the F1 and the grade per question;
- `audit.jsonl`, one line per `run` that wrote or answered, with the same
  `no_answer_phase_writes` check as the adapter's `run`;
- `score.json`, which holds the pins, the overall and per-category F1, the
  grade counts, a judge score (correct 1, partially 0.5, wrong 0), and
  whether every audit was clean. Its `model` and `judge_model` come from the
  answer and judge rows; `score` refuses a file whose rows name more than one.

The outputs carry the dataset's text, so keep them out of the repository.

Limits:
- Without an embedder, recall returns no hits (see above), so every answer
  abstains. A run without `OPENAI_API_KEY` then checks the pipeline and the
  output format, not memory quality.
- All of a conversation's lines are claims in one group, so the per-run
  scenario marker and the over-fetch isolate conversations, as for
  AMA-Bench.

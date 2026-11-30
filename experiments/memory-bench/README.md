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
- `OPENAI_API_KEY`: passed to the server, for embeddings. Without it, recall
  falls back to lexical search.

Binaries: `--bin-dir <dir>`, otherwise `${CARGO_TARGET_DIR:-target}/debug`.

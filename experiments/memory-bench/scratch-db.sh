#!/usr/bin/env bash
# scratch-db.sh: a throwaway EpiGraph for the memory benchmark.
#
#   scratch-db.sh up [--docker | --cluster <superuser DSN>] [--bin-dir <dir>] [--build]
#   scratch-db.sh teardown <state dir>
#
# `up` creates a new database, migrates it to head, provisions the canonical
# OAuth clients, starts epigraph-api (`server`) on a loopback port as a
# least-privilege login, mints an `epigraph-admin` token, checks it against an
# authenticated route, and prints, one per line on stdout:
#
#   MEMBENCH_STATE_DIR=<dir>          pass this to `teardown`
#   EPIGRAPH_BENCH_BASE_URL=http://127.0.0.1:<port>
#   EPIGRAPH_BENCH_TOKEN=<access token>
#
# <state dir>/bench.env (mode 0600) holds the same lines plus the admin
# client's id and secret, for re-minting a token after it expires.
# Everything else goes to stderr. On any failure `up` tears down what it had
# created and exits non-zero.
#
# Where the database lives:
#   --docker (default)  a new pgvector container on a random loopback port,
#                       labelled with this run's nonce; teardown removes it.
#   --cluster <DSN>     a new database epigraph_membench_<12 hex> on an
#                       existing THROWAWAY cluster (for example the service
#                       container a CI job provides), reached with a superuser
#                       DSN `postgres://user:password@127.0.0.1:<port>/<db>`.
#                       The DSN must be on a loopback host with an explicit
#                       port that is not 5432; anything else is refused. The
#                       new database is stamped with COMMENT ON DATABASE and
#                       the run's nonce, and teardown drops only a database
#                       (and login role) that carries it. As with any
#                       fresh migrate, the DSN's user must be the role named
#                       `epigraph` (migration 077 grants default privileges
#                       FOR ROLE epigraph, the migration runner).
#
# The script never accepts a DSN for the benchmark database itself: it builds
# every DSN from the name it generated, and runs every child (epigraph-migrate,
# bootstrap_clients, server, psql) with an empty environment plus an allowlist
# (scratch-lib.sh, mb_child), so an exported DATABASE_URL,
# MIGRATION_DATABASE_URL, MAINTENANCE_DATABASE_URL or PG* variable cannot
# point a child anywhere else. Each child runs in the state directory, which
# holds an empty .env: dotenv searches the working directory and then its
# parents and loads the first .env it finds, so the empty one keeps a .env
# planted further up (in /tmp, say) from refilling that environment. No
# secret goes on a command line, where any local user could read it with ps.
#
# Binaries: --bin-dir, else ${CARGO_TARGET_DIR:-<repo>/target}/debug. --build
# first runs `cargo build --locked -p epigraph-api -p epigraph-cli --bin server
# --bin epigraph-migrate --bin bootstrap_clients` in the repository.
#
# Environment (optional): MEMBENCH_STATE_ROOT (default ${TMPDIR:-/tmp}),
# MEMBENCH_PG_IMAGE (default pgvector/pgvector:pg16), OPENAI_API_KEY (passed
# to the server for embeddings; without it no claim gets an embedding and
# recall returns no hits).
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
# shellcheck source=scratch-lib.sh
. "$HERE/scratch-lib.sh"

PG_IMAGE=${MEMBENCH_PG_IMAGE:-pgvector/pgvector:pg16}
STATE_ROOT=${MEMBENCH_STATE_ROOT:-${TMPDIR:-/tmp}}

say() { echo "scratch-db: $*" >&2; }
die() { say "$*"; exit 1; }

usage() {
  sed -n '2,6p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
  exit 64
}

# --- state ------------------------------------------------------------------

# state_put <key> <value>: rewrite the state file with <key> set. Called after
# each resource is created, so a failure part-way leaves a file teardown can
# act on.
state_put() {
  local f="$STATE/state.env" tmp
  tmp=$(mktemp "$STATE/.state.XXXXXX")
  { grep -v "^$1=" "$f" 2>/dev/null || true; printf '%s=%s\n' "$1" "$2"; } >"$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$f"
}

# --- SQL on the scratch cluster, as its superuser ---------------------------

# mb_sql <database> <sql>: SQL on psql's STDIN (never -c: a CREATE ROLE ...
# PASSWORD in argv is readable by every local user), tuples only, stop on
# error. psql runs each statement of a script in its own transaction; a
# caller that needs several in one wraps them in BEGIN; ... COMMIT;.
# The password reaches psql by environment, never as an argument.
mb_sql() {
  local db=$1 sql=$2
  [[ -n ${STATE:-} ]] || die "mb_sql before the state directory exists"
  if [[ $MB_BACKEND == docker ]]; then
    # Inside the container, over its unix socket (trust auth for local).
    # -i: without it docker gives psql an empty stdin, and psql runs nothing
    # and exits 0.
    docker exec -i "$MB_CONTAINER" psql -X -q -tA -v ON_ERROR_STOP=1 \
      -U "$MB_SU_USER" -d "$db" <<<"$sql"
  elif command -v psql >/dev/null; then
    mb_child "$STATE" PGPASSWORD="$MB_SU_PASS" PGCONNECT_TIMEOUT=10 -- \
      psql -X -q -tA -v ON_ERROR_STOP=1 -h "$MB_PG_HOST" -p "$MB_PG_PORT" \
      -U "$MB_SU_USER" -d "$db" <<<"$sql"
  else
    # `-e NAME` with no value: docker copies NAME from its own environment.
    PGPASSWORD="$MB_SU_PASS" docker run --rm -i --network host -e PGPASSWORD "$PG_IMAGE" \
      psql -X -q -tA -v ON_ERROR_STOP=1 -h "$MB_PG_HOST" -p "$MB_PG_PORT" \
      -U "$MB_SU_USER" -d "$db" <<<"$sql"
  fi
}

# --- up -----------------------------------------------------------------------

# start_container: the container named in the state file, published on a
# kernel-chosen loopback port (read back afterwards, so runs never collide).
start_container() {
  local i port
  # POSTGRES_PASSWORD by name: docker copies it from its own environment, so
  # the password is not in docker's argv.
  POSTGRES_PASSWORD="$MB_SU_PASS" docker run -d --name "$MB_CONTAINER" \
    --label "epigraph.membench.nonce=$MB_NONCE" \
    -e POSTGRES_USER="$MB_SU_USER" -e POSTGRES_PASSWORD -e POSTGRES_DB="$MB_SU_DB" \
    -p 127.0.0.1::5432 --shm-size=256m "$PG_IMAGE" \
    postgres -c max_connections=200 -c max_locks_per_transaction=256 -c fsync=off \
    -c full_page_writes=off >/dev/null
  # Ready on TCP means the final server: the image's init pass listens on the
  # unix socket only.
  for ((i = 0; i < 90; i++)); do
    docker exec "$MB_CONTAINER" pg_isready -q -h 127.0.0.1 -U "$MB_SU_USER" && break
    sleep 1
  done
  ((i < 90)) || die "the scratch Postgres container never became ready"
  port=$(docker port "$MB_CONTAINER" 5432/tcp | sed -nE 's/^127\.0\.0\.1:([0-9]+)$/\1/p' | head -1)
  mb_is_port "$port" || die "cannot read the container's published port"
  MB_PG_PORT=$port
  state_put MB_PG_PORT "$MB_PG_PORT"
}

# The server's own `Server listening on <addr>` line names the bound port
# (EPIGRAPH_PORT=0 lets the kernel pick one, so two runs never collide).
wait_for_listen() {
  local i addr
  for ((i = 0; i < 180; i++)); do
    addr=$(sed -E 's/\x1b\[[0-9;]*m//g' "$STATE/server.log" 2>/dev/null |
      sed -nE 's/.*Server listening on (127\.0\.0\.1:[0-9]+).*/\1/p' | head -1)
    [[ -n $addr ]] && { printf '%s' "$addr"; return 0; }
    kill -0 "$MB_SERVER_PID" 2>/dev/null || { say "the server exited during start-up; last lines:"; tail -20 "$STATE/server.log" >&2; return 1; }
    sleep 1
  done
  say "the server did not report a listening address in 180 s"
  return 1
}

cmd_up() {
  local backend=docker cluster_dsn= bindir= build=0
  # stdout carries only the three result lines (fd 3); everything a step
  # prints goes to stderr.
  exec 3>&1 1>&2
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --docker) backend=docker; shift ;;
      --cluster) backend=cluster; cluster_dsn=${2:?--cluster needs a DSN}; shift 2 ;;
      --bin-dir) bindir=${2:?--bin-dir needs a directory}; shift 2 ;;
      --build) build=1; shift ;;
      *) usage ;;
    esac
  done
  # Refuse a bad cluster DSN before anything is created.
  [[ $backend == cluster ]] && mb_guard_cluster_dsn "$cluster_dsn"

  if ((build)); then
    say "building server, epigraph-migrate and bootstrap_clients"
    (cd "$REPO" && SQLX_OFFLINE=true cargo build --locked -p epigraph-api -p epigraph-cli \
      --bin server --bin epigraph-migrate --bin bootstrap_clients >&2)
  fi
  bindir=${bindir:-${CARGO_TARGET_DIR:-$REPO/target}/debug}
  bindir=$(cd "$bindir" && pwd) || die "no binary directory $bindir"
  local b
  for b in server epigraph-migrate bootstrap_clients; do
    [[ -x $bindir/$b ]] || die "$bindir/$b is missing; pass --build or --bin-dir"
  done
  command -v curl >/dev/null || die "curl is required"

  MB_ID=$(mb_hex 12) MB_NONCE=$(mb_hex 32) MB_BACKEND=$backend
  MB_DB=$(mb_db_name "$MB_ID") MB_ROLE=$(mb_role_name "$MB_ID") MB_CONTAINER=
  MB_SERVER_PID= MB_SERVER_BIN="$bindir/server"
  if [[ $backend == docker ]]; then
    MB_CONTAINER=$(mb_container_name "$MB_ID")
    # The superuser is named `epigraph` because the migrations require it:
    # 077 grants default privileges FOR ROLE epigraph, the migration runner.
    MB_SU_USER=epigraph MB_SU_PASS=$(mb_hex 32) MB_SU_DB=postgres MB_PG_HOST=127.0.0.1 MB_PG_PORT=
  fi
  mb_state_check
  STATE="$STATE_ROOT/epigraph-membench-$MB_ID"
  # The empty .env ends dotenv's upward search here (see mb_child); it exists
  # before any child runs.
  (umask 077 && mkdir "$STATE" && : >"$STATE/.env")
  # Every name is recorded BEFORE the thing it names is created, so a failure
  # at any later point leaves a state file teardown can act on.
  local k
  for k in MB_ID MB_NONCE MB_BACKEND MB_DB MB_ROLE MB_CONTAINER MB_SU_USER MB_SU_PASS \
    MB_SU_DB MB_PG_HOST MB_PG_PORT MB_SERVER_BIN; do
    state_put "$k" "${!k}"
  done
  # From here on, any failure tears down what exists.
  trap 'rc=$?; trap - EXIT; if [[ $rc != 0 ]]; then say "up failed (exit $rc); tearing down $STATE"; cmd_teardown "$STATE" || true; fi; exit $rc' EXIT

  if [[ $backend == docker ]]; then
    start_container
  fi

  # CREATE DATABASE without IF NOT EXISTS: it succeeds only for a name that
  # did not exist, so the database the comment marks is one this run made.
  say "creating database $MB_DB on 127.0.0.1:$MB_PG_PORT ($backend)"
  mb_sql "$MB_SU_DB" "CREATE DATABASE $MB_DB"
  mb_sql "$MB_SU_DB" "COMMENT ON DATABASE $MB_DB IS '$MB_COMMENT_PREFIX$MB_NONCE'"

  local su_dsn app_dsn app_pass out
  su_dsn=$(mb_scratch_dsn "$MB_SU_USER" "$MB_SU_PASS" "$MB_PG_HOST" "$MB_PG_PORT" "$MB_DB")
  say "migrating $MB_DB to head"
  out=$(mb_child "$STATE" MIGRATION_DATABASE_URL="$su_dsn" DATABASE_URL="$su_dsn" -- \
    "$bindir/epigraph-migrate" 2>"$STATE/migrate.log") || { tail -20 "$STATE/migrate.log" >&2; die "epigraph-migrate failed"; }
  grep -q '^migrations: ok ' <<<"$out" || die "epigraph-migrate printed no 'migrations: ok' line"
  say "$(grep '^migrations: ok ' <<<"$out" | tail -1)"

  # The API's login, as docs/deploy.md section 2 step 4 makes it: a member of
  # epigraph_app (created by the migrations), no superuser, no BYPASSRLS, so
  # the benchmark runs under the row-level security production runs under.
  # One transaction: the role exists only with its marker.
  app_pass=$(mb_hex 32)
  mb_sql "$MB_DB" "BEGIN; CREATE ROLE $MB_ROLE LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION INHERIT PASSWORD '$app_pass' IN ROLE epigraph_app; COMMENT ON ROLE $MB_ROLE IS '$MB_COMMENT_PREFIX$MB_NONCE'; ALTER ROLE $MB_ROLE SET role = 'epigraph_app'; COMMIT;"
  app_dsn=$(mb_scratch_dsn "$MB_ROLE" "$app_pass" "$MB_PG_HOST" "$MB_PG_PORT" "$MB_DB")

  say "provisioning the canonical OAuth clients"
  # The DSN by environment only (clap reads --database-url from DATABASE_URL):
  # as an argument it would show the superuser password in ps.
  out=$(mb_child "$STATE" DATABASE_URL="$su_dsn" MAINTENANCE_DATABASE_URL="$su_dsn" -- \
    "$bindir/bootstrap_clients" \
    --legal-entity-name "memory-bench scratch" --legal-contact-email "bench@example.com" \
    2>"$STATE/bootstrap.log") || { tail -20 "$STATE/bootstrap.log" >&2; die "bootstrap_clients failed"; }
  local admin_id admin_secret
  admin_id=$(sed -nE 's/^CREATED: name=epigraph-admin +client_id=([^ ]+) client_secret=([^ ]+)$/\1/p' <<<"$out")
  admin_secret=$(sed -nE 's/^CREATED: name=epigraph-admin +client_id=([^ ]+) client_secret=([^ ]+)$/\2/p' <<<"$out")
  [[ -n $admin_id && -n $admin_secret ]] || die "bootstrap_clients did not create epigraph-admin"

  : >"$STATE/providers.toml"
  say "starting the API server"
  # Its own session (setsid) with every stream redirected, so it outlives
  # this shell and holds no terminal or ssh channel open. `exec` all the way
  # down: the PID recorded is the server's own. MEMBENCH_NONCE marks it as
  # this run's (mb_pid_is_server), so teardown never signals another run's.
  (mb_child_exec "$STATE" MEMBENCH_NONCE="$MB_NONCE" DATABASE_URL="$app_dsn" EPIGRAPH_JWT_SECRET="$(mb_hex 64)" \
    EPIGRAPH_PROVIDERS_CONFIG="$STATE/providers.toml" EPIGRAPH_BIND_ADDR=127.0.0.1 \
    EPIGRAPH_PORT=0 EPIGRAPH_METRICS_ADDR=127.0.0.1:0 \
    RUST_LOG="${RUST_LOG:-info}" -- setsid "$bindir/server") </dev/null >"$STATE/server.log" 2>&1 3>&- &
  MB_SERVER_PID=$!
  state_put MB_SERVER_PID "$MB_SERVER_PID"
  local addr base token code
  addr=$(wait_for_listen) || die "the server did not start"
  mb_pid_is_server "$MB_SERVER_PID" "$MB_SERVER_BIN" "$MB_NONCE" || die "PID $MB_SERVER_PID is not this run's server"
  base="http://$addr"

  curl -fsS --max-time 10 "$base/health" | grep -q '"status":"healthy"' || die "GET /health is not healthy"
  # The client secret and the token go to curl on stdin, not in argv.
  token=$(curl -fsS --max-time 20 -X POST "$base/oauth/token" -H 'Content-Type: application/json' \
    --data-binary @- <<<"{\"grant_type\":\"client_credentials\",\"client_id\":\"$admin_id\",\"client_secret\":\"$admin_secret\"}" |
    sed -nE 's/.*"access_token":"([^"]+)".*/\1/p')
  [[ -n $token ]] || die "the client_credentials grant returned no access token"
  # The token reaches the database: an authenticated read, through RLS, as the
  # least-privilege login.
  code=$(curl -sS --max-time 20 -o /dev/null -w '%{http_code}' -H @- "$base/api/v1/claims" <<<"Authorization: Bearer $token")
  [[ $code == 200 ]] || die "GET /api/v1/claims with the admin token answered $code, not 200"

  (umask 077 && cat >"$STATE/bench.env" <<EOF
MEMBENCH_STATE_DIR=$STATE
EPIGRAPH_BENCH_BASE_URL=$base
EPIGRAPH_BENCH_TOKEN=$token
EPIGRAPH_BENCH_CLIENT_ID=$admin_id
EPIGRAPH_BENCH_CLIENT_SECRET=$admin_secret
EOF
  )
  say "up: $base (database $MB_DB, server PID $MB_SERVER_PID); tear down with: $0 teardown $STATE"
  printf 'MEMBENCH_STATE_DIR=%s\nEPIGRAPH_BENCH_BASE_URL=%s\nEPIGRAPH_BENCH_TOKEN=%s\n' "$STATE" "$base" "$token" >&3
  trap - EXIT
}

# --- teardown ---------------------------------------------------------------

stop_server() {
  local i
  [[ -n $MB_SERVER_PID ]] || return 0
  if ! kill -0 "$MB_SERVER_PID" 2>/dev/null; then
    say "server PID $MB_SERVER_PID is not running"
    return 0
  fi
  if ! mb_pid_is_server "$MB_SERVER_PID" "$MB_SERVER_BIN" "$MB_NONCE"; then
    say "NOT signalling PID $MB_SERVER_PID: it is not this run's $MB_SERVER_BIN (the PID was reused)"
    return 0
  fi
  kill -TERM "$MB_SERVER_PID"
  for ((i = 0; i < 30; i++)); do
    kill -0 "$MB_SERVER_PID" 2>/dev/null || { say "server PID $MB_SERVER_PID stopped"; return 0; }
    sleep 1
  done
  kill -KILL "$MB_SERVER_PID" 2>/dev/null || true
  say "server PID $MB_SERVER_PID killed after 30 s"
}

# drop_marked <kind> <name> <marker query> <existence query>: drop the
# database or role only when it carries this run's comment; nothing to do when
# it does not exist. Returns 2 on a mismatch.
drop_marked() {
  local kind=$1 name=$2 query=$3 comment
  comment=$(mb_sql "$MB_SU_DB" "$query") || { say "cannot read the $kind $name's marker"; return 1; }
  if [[ -z $comment ]]; then
    if [[ -z $(mb_sql "$MB_SU_DB" "$4") ]]; then
      say "$kind $name does not exist"
      return 0
    fi
  fi
  if [[ $comment != "$MB_COMMENT_PREFIX$MB_NONCE" ]]; then
    say "REFUSING to drop $kind $name: it does not carry this run's marker, so this script did not create it"
    return 2
  fi
  if [[ $kind == database ]]; then
    mb_sql "$MB_SU_DB" "DROP DATABASE $name WITH (FORCE)"
  else
    mb_sql "$MB_SU_DB" "DROP ROLE $name"
  fi
  say "dropped $kind $name"
}

cmd_teardown() {
  local dir=${1:-}
  [[ -n $dir ]] || usage
  # Plain variables, not `local`: the lib's loader assigns the globals.
  mb_state_load "$dir/state.env"
  [[ $(basename "$dir") == "epigraph-membench-$MB_ID" ]] || {
    say "refusing: $dir is not the state directory of run $MB_ID"; exit 2; }
  STATE=$dir
  # A state dir `up` made always has the empty .env; recreate it if it was
  # deleted. A NON-empty one is refused by mb_child.
  [[ -e $dir/.env || -L $dir/.env ]] || (umask 077 && : >"$dir/.env")
  local rc=0
  stop_server
  if [[ $MB_BACKEND == docker ]]; then
    # The database and the login live and die with the container.
    local label
    if label=$(docker inspect -f '{{ index .Config.Labels "epigraph.membench.nonce" }}' "$MB_CONTAINER" 2>/dev/null); then
      if [[ $label == "$MB_NONCE" ]]; then
        docker rm -f -v "$MB_CONTAINER" >/dev/null
        say "removed container $MB_CONTAINER"
      else
        say "REFUSING to remove container $MB_CONTAINER: it does not carry this run's label"
        rc=2
      fi
    else
      say "container $MB_CONTAINER does not exist"
    fi
  else
    drop_marked database "$MB_DB" \
      "SELECT shobj_description(oid, 'pg_database') FROM pg_database WHERE datname = '$MB_DB'" \
      "SELECT 1 FROM pg_database WHERE datname = '$MB_DB'" || rc=$?
    # The role only after its database: the role owns nothing elsewhere, but
    # it holds privileges inside the database until that is dropped.
    if [[ $rc == 0 ]]; then
      drop_marked role "$MB_ROLE" \
        "SELECT shobj_description(oid, 'pg_authid') FROM pg_roles WHERE rolname = '$MB_ROLE'" \
        "SELECT 1 FROM pg_roles WHERE rolname = '$MB_ROLE'" || rc=$?
    fi
  fi
  if [[ $rc == 0 ]]; then
    rm -rf -- "$dir"
    say "teardown of $MB_ID complete"
  else
    say "teardown of $MB_ID INCOMPLETE (exit $rc); state kept in $dir"
  fi
  return "$rc"
}

case "${1:-}" in
  up) shift; cmd_up "$@" ;;
  teardown) shift; cmd_teardown "$@" ;;
  *) usage ;;
esac

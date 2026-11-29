#!/usr/bin/env bash
# Self-test for scratch-db.sh. No database, no network, no docker: psql, curl,
# docker and the three EpiGraph binaries are stubs that record what they were given,
# and the stub psql keeps a fake catalogue (databases, roles, their comments)
# in files.
#
# Asserts that:
#   1. a cluster DSN is refused (exit 2, with the reason) on port 5432, with no
#      port, on a non-loopback host, with a query string or as a unix socket,
#      and accepted on a loopback host with another port; a DSN is never built
#      for a database that is not a scratch name;
#   2. `up` runs every child with a SCRUBBED environment: under a caller whose
#      DATABASE_URL, MIGRATION_DATABASE_URL, MAINTENANCE_DATABASE_URL and PG*
#      variables all name another cluster, no child sees that cluster, and each
#      child's DSN names the scratch database `up` created;
#   3. `up` prints exactly the state dir, base URL and token on stdout, and
#      keeps the client secret in a 0600 bench.env;
#   4. `teardown` stops the recorded server and drops the database and role it
#      created;
#   5. `teardown` refuses, and drops nothing, when the database does not carry
#      the run's marker, or the state file names a database the run did not
#      create; it does not signal a recorded PID that is not the server;
#   6. a failing `up` tears down what it had created.
#   7. every child that loads a .env (server, bootstrap_clients, migrate; the
#      stubs walk up from their working directory as dotenvy does) finds the
#      EMPTY .env in the state directory, not the poisoned one planted above
#      it, and a child is refused in a directory without that stopper.
#   8. no secret (the superuser password, the login password, the client
#      secret, the JWT secret, the token) appears in any recorded argv.
#   9. a 5432 port with leading zeros is refused, in a DSN and in a state file.
#  10. teardown does not signal a process running the same server binary for
#      ANOTHER run (another nonce in its environment).
#  11. teardown refuses a role without the run's marker.
#  12. the --docker path (a stub docker): up creates a labelled container and
#      a database in it, teardown removes it, and refuses one whose label is
#      not this run's.
# `up`'s stdout goes to a file, not a pipe: a server left holding the caller's
# stdout would hang a `$(...)` caller (an ssh session, a CI step) forever, so
# the test asserts directly that the server holds no descriptor on it. Each
# `up` and `teardown` also runs under a 60 s timeout.
#
# Usage: experiments/memory-bench/test-scratch-db.sh
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SCRIPT="$here/scratch-db.sh"
T=$(mktemp -d)
cleanup() {
  local p
  for p in $(cat "$T/pids" 2>/dev/null); do kill "$p" 2>/dev/null || true; done
  rm -rf "$T"
}
trap cleanup EXIT
failures=0
pass() { echo "ok   - $1"; }
fail() { echo "FAIL - $1"; failures=$((failures + 1)); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }

# --- stubs ----------------------------------------------------------------------
mkdir -p "$T/bin" "$T/cat" "$T/state"
# Every stub writes its environment to $T/env.<name> (one VAR=value a line).
# Every stub also appends its argv to $T/argv.log: no secret may appear there.
cat >"$T/bin/psql" <<EOF
#!/usr/bin/env bash
env >>"$T/env.psql"
printf 'psql %s\n' "\$*" >>"$T/argv.log"
sql=; db=; have_c=
while [[ \$# -gt 0 ]]; do
  case "\$1" in -c) sql=\$2; have_c=1; shift 2 ;; -d) db=\$2; shift 2 ;; *) shift ;; esac
done
# Like psql: no -c means the script is on stdin (empty stdin: nothing runs).
[[ -n \$have_c ]] || sql=\$(cat)
printf '%s\t%s\n' "\$db" "\$sql" >>"$T/sql.log"
sql=\${sql#BEGIN; }
C="$T/cat"
case "\$sql" in
  "CREATE DATABASE "*) n=\${sql#CREATE DATABASE }; [[ ! -e \$C/db-\$n ]] || { echo "exists" >&2; exit 1; }; : >"\$C/db-\$n" ;;
  "COMMENT ON DATABASE "*) n=\${sql#COMMENT ON DATABASE }; n=\${n%% *}; c=\${sql#*IS \'}; printf '%s' "\${c%\'}" >"\$C/dbc-\$n" ;;
  "CREATE ROLE "*) n=\${sql#CREATE ROLE }; n=\${n%% *}; : >"\$C/role-\$n"; c=\${sql#*IS \'}; printf '%s' "\${c%%\'*}" >"\$C/rolec-\$n" ;;
  "SELECT shobj_description(oid, 'pg_database')"*) n=\${sql##*datname = \'}; n=\${n%\'}; [[ -e \$C/db-\$n ]] && cat "\$C/dbc-\$n" 2>/dev/null; echo ;;
  "SELECT 1 FROM pg_database"*) n=\${sql##*datname = \'}; n=\${n%\'}; [[ -e \$C/db-\$n ]] && echo 1 || true ;;
  "SELECT shobj_description(oid, 'pg_authid')"*) n=\${sql##*rolname = \'}; n=\${n%\'}; [[ -e \$C/role-\$n ]] && cat "\$C/rolec-\$n" 2>/dev/null; echo ;;
  "SELECT 1 FROM pg_roles"*) n=\${sql##*rolname = \'}; n=\${n%\'}; [[ -e \$C/role-\$n ]] && echo 1 || true ;;
  "DROP DATABASE "*) n=\${sql#DROP DATABASE }; n=\${n%% *}; rm -f "\$C/db-\$n" "\$C/dbc-\$n" ;;
  "DROP ROLE "*) n=\${sql#DROP ROLE }; rm -f "\$C/role-\$n" "\$C/rolec-\$n" ;;
esac
EOF
# The dotenv emulation the three Rust binaries share (dotenvy 0.15
# dotenv(): search the working directory, then each parent up to /, load the
# FIRST .env found without overriding what is set). Records the file found.
cat >"$T/dotenv.sh" <<'EOF'
stub_dotenv() {
  local d=$PWD line k
  while :; do
    if [[ -f $d/.env ]]; then
      printf '%s\n' "$d/.env" >"$STUB_T/dotenv.$1"
      while IFS= read -r line; do
        [[ $line == *=* ]] || continue
        k=${line%%=*}
        [[ -n ${!k+x} ]] || export "$line"
      done <"$d/.env"
      return
    fi
    [[ $d == / ]] && break
    d=$(dirname "$d")
  done
  echo none >"$STUB_T/dotenv.$1"
}
EOF
cat >"$T/bin/epigraph-migrate" <<EOF
#!/usr/bin/env bash
STUB_T="$T"; . "$T/dotenv.sh"; stub_dotenv migrate
printf 'migrate %s\n' "\$*" >>"$T/argv.log"
env >"$T/env.migrate"
echo "migrations: ok db_head=1 binary_head=1 applied=1"
EOF
cat >"$T/bin/bootstrap_clients" <<EOF
#!/usr/bin/env bash
STUB_T="$T"; . "$T/dotenv.sh"; stub_dotenv bootstrap
printf 'bootstrap %s\n' "\$*" >>"$T/argv.log"
env >"$T/env.bootstrap"
[[ -e "$T/fail-bootstrap" ]] && { echo "stub: asked to fail" >&2; exit 1; }
echo "CREATED: name=epigraph-admin   client_id=epigraph_0123 client_secret=s3cr3t"
echo "CREATED: name=epigraph-ro      client_id=epigraph_4567 client_secret=other"
EOF
cat >"$T/bin/server" <<EOF
#!/usr/bin/env bash
STUB_T="$T"; . "$T/dotenv.sh"; stub_dotenv server
printf 'server %s\n' "\$*" >>"$T/argv.log"
[[ -n \${STUB_NO_ENV_RECORD:-} ]] || env >"$T/env.server"
echo "\$\$" >>"$T/pids"
echo "INFO epigraph_api: Server listening on 127.0.0.1:45999"
trap 'exit 0' TERM
while :; do sleep 0.2; done
EOF
cat >"$T/bin/curl" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"$T/curl.log"
printf 'curl %s\n' "\$*" >>"$T/argv.log"
# Like curl: '@-' (a -d/--data-binary body or a -H header file) is stdin.
in=
case " \$* " in *" @- "*) in=\$(cat); printf 'STDIN %s\n' "\$in" >>"$T/curl.log" ;; esac
case "\$*" in
  *"/health"*) echo '{"status":"healthy","version":"x"}' ;;
  *"/oauth/token"*) grep -q '"client_secret":"s3cr3t"' <<<"\$in" || exit 22
    echo '{"access_token":"tok123","token_type":"bearer","expires_in":900}' ;;
  *"/api/v1/claims"*) grep -qx 'Authorization: Bearer tok123' <<<"\$in" && printf 200 || printf 401 ;;
  *) exit 7 ;;
esac
EOF
# A stub docker: containers are files in $T/docker (their label inside);
# `exec ... psql` runs the stub psql, forwarding stdin ONLY with -i, as docker
# does, so a missing -i shows up as SQL that never ran.
mkdir -p "$T/docker"
cat >"$T/bin/docker" <<EOF
#!/usr/bin/env bash
printf 'docker %s\n' "\$*" >>"$T/argv.log"
D="$T/docker"
sub=\$1; shift
case "\$sub" in
  run)
    name=; label=; pass_env=
    while [[ \$# -gt 0 ]]; do
      case "\$1" in
        -d|--rm|-i) shift ;;
        --name) name=\$2; shift 2 ;;
        --label) label=\${2#epigraph.membench.nonce=}; shift 2 ;;
        -e) [[ \$2 == POSTGRES_PASSWORD ]] && pass_env=\${POSTGRES_PASSWORD:-}; shift 2 ;;
        -p|--shm-size|--network) shift 2 ;;
        --shm-size=*) shift ;;
        *) break ;;
      esac
    done
    [[ -n \$name && ! -e \$D/\$name ]] || { echo "stub docker: bad run" >&2; exit 1; }
    [[ -n \$pass_env ]] || { echo "stub docker: no POSTGRES_PASSWORD in the environment" >&2; exit 1; }
    printf '%s' "\$label" >"\$D/\$name"; echo "cid-\$name" ;;
  exec)
    fwd=; [[ \$1 == -i ]] && { fwd=1; shift; }
    name=\$1; shift
    [[ -e \$D/\$name ]] || { echo "stub docker: no container \$name" >&2; exit 1; }
    case "\$1" in
      pg_isready) exit 0 ;;
      psql) shift; if [[ -n \$fwd ]]; then psql "\$@"; else psql "\$@" </dev/null; fi ;;
      *) exit 1 ;;
    esac ;;
  port) [[ -e \$D/\$1 ]] && echo "127.0.0.1:55433" ;;
  inspect) name=\${*: -1}; [[ -e \$D/\$name ]] || exit 1; cat "\$D/\$name"; echo ;;
  rm) name=\${*: -1}; rm -f "\$D/\$name"; echo "\$name" >>"$T/docker-rm.log" ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$T/bin/"*
export PATH="$T/bin:$PATH"
export MEMBENCH_STATE_ROOT="$T/state"
# A .env ABOVE the state root, as a planted /tmp/.env would be: a child that
# walks up from the state directory past an empty .env would load it.
cat >"$T/.env" <<'EOF'
DATABASE_URL=postgres://prod:prod@prod.invalid:5432/epigraph
MIGRATION_DATABASE_URL=postgres://prod:prod@prod.invalid:5432/epigraph
MAINTENANCE_DATABASE_URL=postgres://prod:prod@prod.invalid:5432/epigraph
EPIGRAPH_MIGRATE_ON_BOOT=1
EPIGRAPH_ALLOW_ALL_IDENTITIES=1
PGHOST=prod.invalid
EOF
# A distinctive superuser password, so a leak into argv cannot hide.
SUPW=Su9erSecretPw

# --- 1. the cluster DSN guard -------------------------------------------------------
guard() {
  local name=$1 dsn=$2 want=$3 frag=$4 rc=0 err
  err=$(bash -c '. "$1/scratch-lib.sh"; mb_guard_cluster_dsn "$2"; echo "$MB_SU_USER|$MB_PG_HOST|$MB_PG_PORT|$MB_SU_DB"' _ "$here" "$dsn" 2>&1) || rc=$?
  if [[ $rc != "$want" ]]; then fail "$name: want rc=$want, got rc=$rc ($err)"; return; fi
  if ! grep -qF -- "$frag" <<<"$err"; then fail "$name: '$frag' not in '$err'"; return; fi
  pass "$name"
}
guard "loopback DSN on another port is accepted" 'postgres://su:pw@127.0.0.1:5433/postgres' 0 'su|127.0.0.1|5433|postgres'
guard "localhost DSN is accepted"                'postgresql://su:pw@localhost:15432/epigraph' 0 'su|localhost|15432|epigraph'
guard "DSN on 5432 is refused"                   'postgres://su:pw@127.0.0.1:5432/postgres' 2 'production port'
guard "DSN with no port is refused"              'postgres://su:pw@127.0.0.1/postgres' 2 'no explicit port'
guard "non-loopback DSN is refused"              'postgres://su:pw@db.internal:5433/postgres' 2 'not loopback'
guard "DSN with a query string is refused"       'postgres://su:pw@127.0.0.1:5433/postgres?sslmode=disable' 2 'not of the form'
guard "unix-socket DSN is refused"               'postgres:///postgres?host=/run/postgresql&port=5433' 2 'not loopback'
guard "DSN on 05432 (libpq reads 5432) is refused" 'postgres://su:pw@127.0.0.1:05432/postgres' 2 'leading zero'
guard "DSN on localhost:005432 is refused"         'postgres://su:pw@localhost:005432/postgres' 2 'leading zero'
guard "DSN on a port above 65535 is refused"      'postgres://su:pw@127.0.0.1:70000/postgres' 2 'not a plain decimal port'
guard "percent-encoded password is refused"       'postgres://su:p%40w@127.0.0.1:5433/postgres' 2 'no percent-encoding'
rc=0; err=$(bash -c '. "$1/scratch-lib.sh"; mb_scratch_dsn u p 127.0.0.1 5433 epigraph' _ "$here" 2>&1) || rc=$?
check "a DSN is never built for a non-scratch database" test "$rc" = 2
mkdir -p "$T/nostop"
rc=0; err=$(bash -c '. "$1/scratch-lib.sh"; mb_child "$2" -- true' _ "$here" "$T/nostop" 2>&1) || rc=$?
check "a child is refused in a directory with no empty .env (exit 2)" bash -c '[[ $1 == 2 && $2 == *"no empty .env"* ]]' _ "$rc" "$err"
echo 'X=1' >"$T/nostop/.env"
rc=0; bash -c '. "$1/scratch-lib.sh"; mb_child "$2" -- true' _ "$here" "$T/nostop" 2>/dev/null || rc=$?
check "a child is refused in a directory whose .env is not empty (exit 2)" test "$rc" = 2

# --- 2 and 3. up, under a poisoned environment ---------------------------------------------
POISON='postgres://prod:prod@prod.invalid:5432/epigraph'
run_up() {
  env DATABASE_URL="$POISON" MIGRATION_DATABASE_URL="$POISON" MAINTENANCE_DATABASE_URL="$POISON" \
    PGHOST=prod.invalid PGPORT=5432 PGDATABASE=epigraph PGUSER=prod PGPASSWORD=prod \
    PGSERVICE=prod EPIGRAPH_MIGRATE_GRANT_SEED_TO_SELF=1 EPIGRAPH_PORT=8080 \
    timeout 60 "$SCRIPT" up --cluster "postgres://su:$SUPW@127.0.0.1:55432/postgres" --bin-dir "$T/bin"
}
rc=0; run_up >"$T/up.out" 2>"$T/up.err" || rc=$?
out=$(cat "$T/up.out")
check "up succeeds against the stubs" test "$rc" = 0
[[ $rc == 0 ]] || sed 's/^/       | /' "$T/up.err"
state=$(sed -n 's/^MEMBENCH_STATE_DIR=//p' <<<"$out")
id=${state##*-}
db="epigraph_membench_$id"
check "stdout is exactly the three result lines" test "$(wc -l <<<"$out")" = 3
check "the base URL is the server's reported loopback address" grep -qx 'EPIGRAPH_BENCH_BASE_URL=http://127.0.0.1:45999' <<<"$out"
check "the token is the admin client's access token" grep -qx 'EPIGRAPH_BENCH_TOKEN=tok123' <<<"$out"
check "the client secret is not printed" bash -c '! grep -q s3cr3t <<<"$1"' _ "$out"
check "bench.env holds the client secret, mode 0600" bash -c 'grep -q "^EPIGRAPH_BENCH_CLIENT_SECRET=s3cr3t$" "$1/bench.env" && [[ $(stat -c %a "$1/bench.env") == 600 ]]' _ "$state"
for c in migrate bootstrap server psql; do
  check "$c sees nothing of the caller's cluster" bash -c '! grep -Eq "prod\.invalid|=prod$" "$1"' _ "$T/env.$c"
  check "$c sees no inherited PG* variable" bash -c '! grep -Eq "^PG(HOST|PORT|DATABASE|USER|SERVICE)=" "$1"' _ "$T/env.$c"
  check "$c sees no seed grant" bash -c '! grep -q "^EPIGRAPH_MIGRATE_GRANT_SEED_TO_SELF=" "$1"' _ "$T/env.$c"
done
check "migrate's MIGRATION_DATABASE_URL is the scratch database" grep -qx "MIGRATION_DATABASE_URL=postgres://su:$SUPW@127.0.0.1:55432/$db" "$T/env.migrate"
check "bootstrap's MAINTENANCE_DATABASE_URL is the scratch database" grep -qx "MAINTENANCE_DATABASE_URL=postgres://su:$SUPW@127.0.0.1:55432/$db" "$T/env.bootstrap"
check "bootstrap's DATABASE_URL is the scratch database" grep -qx "DATABASE_URL=postgres://su:$SUPW@127.0.0.1:55432/$db" "$T/env.bootstrap"
for c in migrate bootstrap server; do
  check "$c's dotenv search stops at the state directory's .env" grep -qx "$state/.env" "$T/dotenv.$c"
  check "$c sees none of the planted .env's settings" bash -c '! grep -Eq "^EPIGRAPH_(MIGRATE_ON_BOOT|ALLOW_ALL_IDENTITIES)=" "$1"' _ "$T/env.$c"
done
check "the state directory's .env is empty" bash -c '[[ -f $1/.env && ! -s $1/.env ]]' _ "$state"
# --- 8. no secret on any command line ----------------------------------------------------
app_pw=$(sed -nE "s#^DATABASE_URL=postgres://${db}_app:([0-9a-f]{32})@.*#\1#p" "$T/env.server")
jwt=$(sed -n 's/^EPIGRAPH_JWT_SECRET=//p' "$T/env.server")
check "the login password and JWT secret were generated" bash -c '[[ ${#1} == 32 && ${#2} == 64 ]]' _ "$app_pw" "$jwt"
for secret in "$SUPW" "$app_pw" s3cr3t "$jwt" tok123; do
  check "no argv holds the secret ${secret:0:4}..." bash -c '! grep -qF -- "$1" "$2"' _ "$secret" "$T/argv.log"
done
check "the role's password went to psql on stdin" grep -qF "PASSWORD '$app_pw'" "$T/sql.log"
check "the server connects as the scratch login to the scratch database" grep -Eqx "DATABASE_URL=postgres://${db}_app:[0-9a-f]{32}@127.0.0.1:55432/$db" "$T/env.server"
check "the server binds loopback on a kernel-chosen port" bash -c 'grep -qx EPIGRAPH_BIND_ADDR=127.0.0.1 "$1" && grep -qx EPIGRAPH_PORT=0 "$1"' _ "$T/env.server"
check "the server's metrics listener is not on the default port" grep -qx 'EPIGRAPH_METRICS_ADDR=127.0.0.1:0' "$T/env.server"
check "the database was created and marked" test -e "$T/cat/db-$db"
check "the login role was created, a member of epigraph_app, without BYPASSRLS" grep -q "CREATE ROLE ${db}_app LOGIN NOSUPERUSER NOBYPASSRLS .* IN ROLE epigraph_app" "$T/sql.log"
check "the admin token was checked on an authenticated route" bash -c 'grep -q "http://127.0.0.1:45999/api/v1/claims" "$1" && grep -qx "STDIN Authorization: Bearer tok123" "$1"' _ "$T/curl.log"

# --- 4. teardown -------------------------------------------------------------------------------
pid=$(sed -n 's/^MB_SERVER_PID=//p' "$state/state.env")
check "the recorded PID is the running server" kill -0 "$pid"
held_stdout() { local f; for f in /proc/"$1"/fd/*; do [[ $(readlink "$f") == "$T/up.out" ]] && return 0; done; return 1; }
check "the server holds no descriptor on up's stdout" bash -c "$(declare -f held_stdout); T=\$2; ! held_stdout \$1" _ "$pid" "$T"
rc=0; timeout 60 "$SCRIPT" teardown "$state" 2>"$T/td.err" || rc=$?
check "teardown succeeds" test "$rc" = 0
[[ $rc == 0 ]] || sed 's/^/       | /' "$T/td.err"
sleep 0.5
check "teardown stopped the server" bash -c '! kill -0 "$1" 2>/dev/null' _ "$pid"
check "teardown dropped the database" grep -q "DROP DATABASE $db WITH (FORCE)" "$T/sql.log"
check "teardown dropped the login role" grep -q "DROP ROLE ${db}_app" "$T/sql.log"
check "teardown removed the state directory" test ! -e "$state"

# --- 5. teardown refusals ----------------------------------------------------------------------
fresh_up() { : >"$T/sql.log"; run_up >"$T/up.out" 2>"$T/up.err"; out=$(cat "$T/up.out"); state=$(sed -n 's/^MEMBENCH_STATE_DIR=//p' <<<"$out"); id=${state##*-}; db="epigraph_membench_$id"; }

fresh_up
printf 'epigraph memory-bench scratch %s' 00000000000000000000000000000000 >"$T/cat/dbc-$db"
rc=0; timeout 60 "$SCRIPT" teardown "$state" 2>"$T/td.err" || rc=$?
check "teardown refuses a database without this run's marker (exit 2)" test "$rc" = 2
check "... and drops no database" bash -c '! grep -q "DROP DATABASE" "$1"' _ "$T/sql.log"
check "... and no role" bash -c '! grep -q "DROP ROLE" "$1"' _ "$T/sql.log"
check "... and keeps the state directory" test -e "$state/state.env"

fresh_up
pid=$(sed -n 's/^MB_SERVER_PID=//p' "$state/state.env")
sed -i "s/^MB_DB=.*/MB_DB=epigraph/" "$state/state.env"
rc=0; timeout 60 "$SCRIPT" teardown "$state" 2>"$T/td.err" || rc=$?
check "teardown refuses a state file naming another database (exit 2)" test "$rc" = 2
check "... and drops nothing" bash -c '! grep -q "DROP " "$1"' _ "$T/sql.log"
check "... and signals nothing" kill -0 "$pid"
kill "$pid" 2>/dev/null || true

fresh_up
pid=$(sed -n 's/^MB_SERVER_PID=//p' "$state/state.env")
kill "$pid"; sleep 0.5
sleep 300 & other=$!; echo "$other" >>"$T/pids"
sed -i "s/^MB_SERVER_PID=.*/MB_SERVER_PID=$other/" "$state/state.env"
rc=0; timeout 60 "$SCRIPT" teardown "$state" 2>"$T/td.err" || rc=$?
check "teardown does not signal a recorded PID that is not the server" kill -0 "$other"
check "... and still drops the database" grep -q "DROP DATABASE $db WITH (FORCE)" "$T/sql.log"
kill "$other" 2>/dev/null || true

fresh_up
pid=$(sed -n 's/^MB_SERVER_PID=//p' "$state/state.env")
kill "$pid"; sleep 0.5
# The same server binary, started for ANOTHER run (another nonce), now holds
# the PID this run recorded.
(cd "$T" && exec env -i PATH="$PATH" STUB_NO_ENV_RECORD=1 MEMBENCH_NONCE=0123456789abcdef0123456789abcdef \
  setsid "$T/bin/server" </dev/null >/dev/null 2>&1) & other=$!; echo "$other" >>"$T/pids"
sleep 0.5
sed -i "s/^MB_SERVER_PID=.*/MB_SERVER_PID=$other/" "$state/state.env"
rc=0; timeout 60 "$SCRIPT" teardown "$state" 2>"$T/td.err" || rc=$?
check "teardown does not signal the same server binary running for another run" kill -0 "$other"
check "... and still completes" test "$rc" = 0
kill "$other" 2>/dev/null || true

fresh_up
printf 'epigraph memory-bench scratch %s' 00000000000000000000000000000000 >"$T/cat/rolec-${db}_app"
rc=0; timeout 60 "$SCRIPT" teardown "$state" 2>"$T/td.err" || rc=$?
check "teardown refuses a role without this run's marker (exit 2)" test "$rc" = 2
check "... and drops no role" bash -c '! grep -q "DROP ROLE" "$1"' _ "$T/sql.log"
check "... and keeps the state directory" test -e "$state/state.env"
rm -f "$T/cat/role-${db}_app" "$T/cat/rolec-${db}_app"

fresh_up
pid=$(sed -n 's/^MB_SERVER_PID=//p' "$state/state.env")
sed -i "s/^MB_PG_PORT=.*/MB_PG_PORT=05432/" "$state/state.env"
rc=0; timeout 60 "$SCRIPT" teardown "$state" 2>"$T/td.err" || rc=$?
check "teardown refuses a state file whose port is 05432 (exit 2)" test "$rc" = 2
check "... and drops nothing" bash -c '! grep -q "DROP " "$1"' _ "$T/sql.log"
kill "$pid" 2>/dev/null || true

# --- 6. a failing up cleans up after itself ----------------------------------------------------------
: >"$T/sql.log"; : >"$T/fail-bootstrap"
rc=0; run_up >"$T/up.out" 2>"$T/up.err" || rc=$?
rm -f "$T/fail-bootstrap"
check "up fails when bootstrap_clients fails" test "$rc" != 0
created=$(sed -nE 's/^postgres\tCREATE DATABASE (epigraph_membench_[0-9a-f]{12})$/\1/p' "$T/sql.log")
check "... after creating a database" test -n "$created"
check "... which it then drops" grep -q "DROP DATABASE $created WITH (FORCE)" "$T/sql.log"
check "... leaving no state directory" test ! -e "$T/state/epigraph-membench-${created##*_}"

# --- 12. the --docker path ---------------------------------------------------------------------
run_up_docker() {
  env DATABASE_URL="$POISON" MIGRATION_DATABASE_URL="$POISON" PGHOST=prod.invalid PGPORT=5432 \
    timeout 60 "$SCRIPT" up --docker --bin-dir "$T/bin"
}
: >"$T/sql.log"; : >"$T/argv.log"
rc=0; run_up_docker >"$T/up.out" 2>"$T/up.err" || rc=$?
check "up --docker succeeds against the stubs" test "$rc" = 0
[[ $rc == 0 ]] || sed 's/^/       | /' "$T/up.err"
state=$(sed -n 's/^MEMBENCH_STATE_DIR=//p' "$T/up.out"); id=${state##*-}; db="epigraph_membench_$id"
ctr="epigraph-membench-$id"
nonce=$(sed -n 's/^MB_NONCE=//p' "$state/state.env")
dsupw=$(sed -n 's/^MB_SU_PASS=//p' "$state/state.env")
check "... started a container labelled with the run's nonce" bash -c '[[ -n $2 && $(cat "$1") == "$2" ]]' _ "$T/docker/$ctr" "$nonce"
check "... created the database inside it (SQL reached psql on stdin)" test -e "$T/cat/db-$db"
check "... migrated it on the container's published port as epigraph" grep -Eqx "MIGRATION_DATABASE_URL=postgres://epigraph:[0-9a-f]{32}@127.0.0.1:55433/$db" "$T/env.migrate"
check "... with the superuser password on no command line" bash -c '[[ ${#1} == 32 ]] && ! grep -qF -- "$1" "$2"' _ "$dsupw" "$T/argv.log"
rc=0; timeout 60 "$SCRIPT" teardown "$state" 2>"$T/td.err" || rc=$?
check "teardown --docker succeeds" test "$rc" = 0
check "... and removes the container" test ! -e "$T/docker/$ctr"
check "... and the state directory" test ! -e "$state"

rc=0; run_up_docker >"$T/up.out" 2>"$T/up.err" || rc=$?
state=$(sed -n 's/^MEMBENCH_STATE_DIR=//p' "$T/up.out"); id=${state##*-}; ctr="epigraph-membench-$id"
printf '%s' 00000000000000000000000000000000 >"$T/docker/$ctr"
: >"$T/docker-rm.log"
rc=0; timeout 60 "$SCRIPT" teardown "$state" 2>"$T/td.err" || rc=$?
check "teardown refuses a container without this run's label (exit 2)" test "$rc" = 2
check "... and removes no container" bash -c '[[ -e $1 && ! -s $2 ]]' _ "$T/docker/$ctr" "$T/docker-rm.log"
check "... and keeps the state directory" test -e "$state/state.env"

echo
if ((failures)); then echo "$failures check(s) FAILED"; exit 1; fi
echo "all checks passed"

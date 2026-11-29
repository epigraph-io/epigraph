# Sourced (never executed) by scratch-db.sh and test-scratch-db.sh: the naming
# rules, the DSN guard, the scrubbed child environment and the state-file
# reader of the memory-benchmark scratch database. No side effect when sourced.
#
# The one safety property every function here serves: the benchmark only ever
# touches a database this script CREATED. Concretely:
#   * a cluster DSN is accepted only on a loopback host with an explicit,
#     plain decimal port (no leading zero) that is not 5432 (the libpq
#     default, which is where a production cluster listens on a host that
#     runs one);
#   * every DSN handed to a child is BUILT here, from a database name of the
#     form epigraph_membench_<12 hex>, never taken from the caller;
#   * every child runs under `env -i` with an allowlist, so an inherited
#     DATABASE_URL, MIGRATION_DATABASE_URL, MAINTENANCE_DATABASE_URL or PG*
#     variable (each of which a child reads BEFORE the DSN it is given) can
#     never redirect it; and it runs in a directory holding an EMPTY .env,
#     because the binaries call dotenvy::dotenv(), which walks from the
#     working directory up to / and loads the first .env it finds (so a
#     planted /tmp/.env would otherwise fill every variable env -i cleared);
#   * no secret is put on a command line (ps shows argv to every user): SQL
#     goes to psql on stdin, passwords reach docker and psql by environment,
#     and curl reads the token request and the bearer header on stdin;
#   * the state file is parsed, not sourced, and every value is checked
#     against the shape `up` wrote, and every object is checked live for the
#     run's random nonce before teardown acts on it (the database and role
#     comments, the container label, the server's MEMBENCH_NONCE), so a
#     tampered file cannot name another database, role, container or process
#     for teardown to destroy.

# The DSN parsers (e2e_dsn_host, e2e_dsn_port) are shared with the e2e harness.
# shellcheck source=../../scripts/e2e/dsn-lib.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../../scripts/e2e" && pwd)/dsn-lib.sh" || {
  echo "scratch-lib.sh: cannot load scripts/e2e/dsn-lib.sh; refusing to run" >&2
  exit 2
}

MB_DB_PREFIX=epigraph_membench_
# The marker `up` writes with COMMENT ON DATABASE; teardown drops a database
# only when its comment is exactly this followed by the run's nonce.
MB_COMMENT_PREFIX='epigraph memory-bench scratch '

# mb_hex <n>: n random lowercase hex characters.
mb_hex() {
  od -An -N"$(( ($1 + 1) / 2 ))" -tx1 /dev/urandom | tr -d ' \n' | cut -c1-"$1"
}

mb_is_id()    { [[ $1 =~ ^[0-9a-f]{12}$ ]]; }
mb_is_nonce() { [[ $1 =~ ^[0-9a-f]{32}$ ]]; }
mb_db_name()  { printf '%s%s' "$MB_DB_PREFIX" "$1"; }
mb_role_name() { printf '%s%s_app' "$MB_DB_PREFIX" "$1"; }
mb_container_name() { printf 'epigraph-membench-%s' "$1"; }
mb_is_scratch_db() { [[ $1 =~ ^epigraph_membench_[0-9a-f]{12}$ ]]; }
# mb_is_port <p>: a TCP port written as libpq reads it back, with no leading
# zero (libpq reads 05432 as 5432, so a string compare with 5432 would pass it).
mb_is_port() { [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && (($1 <= 65535)); }
# A DSN user or password: unreserved characters only. Percent-encoding is
# refused, because psql -U and PGPASSWORD would receive it undecoded.
MB_CRED_RE='^[A-Za-z0-9._~+-]+$'

# mb_is_loopback <host>
mb_is_loopback() {
  case "$1" in 127.0.0.1 | localhost | ::1) return 0 ;; *) return 1 ;; esac
}

# mb_guard_cluster_dsn <dsn>: exit 2 with the reason unless <dsn> is a
# `postgres[ql]://user:password@host:port/db` URL on a loopback host with an
# explicit, plain decimal port other than 5432. On success sets MB_SU_USER, MB_SU_PASS,
# MB_PG_HOST, MB_PG_PORT and MB_SU_DB.
mb_guard_cluster_dsn() {
  local dsn=$1 host port re
  host=$(e2e_dsn_host "$dsn")
  port=$(e2e_dsn_port "$dsn")
  if [[ -z $port ]]; then
    echo "scratch-db: refusing: the cluster DSN names no explicit port; the libpq default, 5432, is where a production cluster listens" >&2
    exit 2
  fi
  if ! mb_is_port "$port"; then
    echo "scratch-db: refusing: the cluster DSN's port '$port' is not a plain decimal port 1-65535 without a leading zero" >&2
    exit 2
  fi
  if ((port == 5432)); then
    echo "scratch-db: refusing: the cluster DSN is on port 5432, the production port. Use a throwaway cluster on another port, or --docker" >&2
    exit 2
  fi
  if ! mb_is_loopback "$host"; then
    echo "scratch-db: refusing: the cluster DSN's host is not loopback (127.0.0.1, localhost or ::1); the benchmark never leaves this machine" >&2
    exit 2
  fi
  re='^postgres(ql)?://([A-Za-z0-9._~+-]+):([A-Za-z0-9._~+-]+)@(\[::1\]|127\.0\.0\.1|localhost):([0-9]+)/([A-Za-z0-9_]+)$'
  if [[ ! $dsn =~ $re ]]; then
    echo "scratch-db: refusing: the cluster DSN is not of the form postgres://user:password@host:port/database (no query string, no percent-encoding)" >&2
    exit 2
  fi
  # The port stored is the port checked above, not a second parse of it.
  if [[ ${BASH_REMATCH[5]} != "$port" ]]; then
    echo "scratch-db: refusing: the cluster DSN's port is ambiguous" >&2
    exit 2
  fi
  MB_SU_USER=${BASH_REMATCH[2]}
  MB_SU_PASS=${BASH_REMATCH[3]}
  MB_PG_HOST=$host
  MB_PG_PORT=${BASH_REMATCH[5]}
  MB_SU_DB=${BASH_REMATCH[6]}
}

# mb_scratch_dsn <user> <password> <host> <port> <db>: the DSN of the scratch
# database. Refuses (exit 2) a database that is not a scratch name or a host
# that is not loopback, so no caller can build a DSN to anything else.
mb_scratch_dsn() {
  local user=$1 pass=$2 host=$3 port=$4 db=$5
  if ! mb_is_scratch_db "$db"; then
    echo "scratch-db: refusing: '$db' is not a scratch database name (${MB_DB_PREFIX}<12 hex>)" >&2
    exit 2
  fi
  if ! mb_is_loopback "$host"; then
    echo "scratch-db: refusing: host '$host' is not loopback" >&2
    exit 2
  fi
  [[ $host == ::1 ]] && host='[::1]'
  printf 'postgres://%s:%s@%s:%s/%s' "$user" "$pass" "$host" "$port" "$db"
}

# mb_child <cwd> [VAR=value ...] -- <command> [args ...]: run <command> in
# <cwd> with an EMPTY environment plus PATH, HOME, an allowlist of harmless
# variables and the assignments given. Nothing else the caller exported
# reaches it: not DATABASE_URL, MIGRATION_DATABASE_URL,
# MAINTENANCE_DATABASE_URL, PGHOST/PGPORT/PGDATABASE/PGUSER/PGPASSWORD/
# PGSERVICE, nor any EPIGRAPH_* setting. <cwd> must hold an EMPTY regular
# .env (up creates it in the state directory): the API server and
# bootstrap_clients call dotenvy::dotenv(), which searches the working
# directory and then every parent up to / and loads the FIRST .env it finds.
# The empty file ends that search before it reaches a planted /tmp/.env or a
# checkout's .env. Without it, the child is refused.
mb_child() {
  (mb_child_exec "$@")
}

# mb_child_exec: mb_child without the subshell; it REPLACES the calling shell
# (so a caller that backgrounds `(mb_child_exec ...) &` records, in $!, the
# PID the command itself ends up with).
mb_child_exec() {
  local cwd=$1 keep=() assigns=() v
  shift
  while [[ $# -gt 0 && $1 != -- ]]; do assigns+=("$1"); shift; done
  [[ ${1:-} == -- ]] && shift
  for v in LANG LC_ALL TZ RUST_LOG RUST_BACKTRACE OPENAI_API_KEY; do
    if [[ -n ${!v:-} ]]; then keep+=("$v=${!v}"); fi
  done
  if [[ ! -f $cwd/.env || -L $cwd/.env || -s $cwd/.env ]]; then
    echo "scratch-db: refusing to run ${1:-?} in $cwd: it holds no empty .env to stop dotenv's search of the parent directories" >&2
    exit 2
  fi
  cd "$cwd" || exit 1
  exec env -i PATH="$PATH" HOME="${HOME:-/nonexistent}" NO_COLOR=1 \
    ${keep[@]+"${keep[@]}"} ${assigns[@]+"${assigns[@]}"} "$@"
}

# mb_state_load <file>: read a state file written by `up` into MB_* variables.
# Parsed line by line, never sourced; an unknown key, a malformed value or a
# missing required key is a refusal (exit 2), so teardown can only act on
# names this script generates.
mb_state_load() {
  local file=$1 line key val
  if [[ ! -f $file ]]; then
    echo "scratch-db: no state file at $file" >&2
    exit 2
  fi
  MB_ID= MB_NONCE= MB_BACKEND= MB_DB= MB_ROLE= MB_CONTAINER= MB_PG_HOST= MB_PG_PORT=
  MB_SU_USER= MB_SU_PASS= MB_SU_DB= MB_SERVER_PID= MB_SERVER_BIN=
  while IFS= read -r line || [[ -n $line ]]; do
    [[ -z $line || $line == \#* ]] && continue
    key=${line%%=*} val=${line#*=}
    case "$key" in
      MB_ID | MB_NONCE | MB_BACKEND | MB_DB | MB_ROLE | MB_CONTAINER | MB_PG_HOST | MB_PG_PORT | \
        MB_SU_USER | MB_SU_PASS | MB_SU_DB | MB_SERVER_PID | MB_SERVER_BIN)
        printf -v "$key" '%s' "$val" ;;
      *) echo "scratch-db: refusing: unknown key in state file: $key" >&2; exit 2 ;;
    esac
  done <"$file"
  mb_state_check
}

# mb_state_check: the MB_* variables are exactly what `up` would have written.
mb_state_check() {
  local bad=
  mb_is_id "$MB_ID" || bad="MB_ID"
  mb_is_nonce "$MB_NONCE" || bad="$bad MB_NONCE"
  [[ $MB_BACKEND == docker || $MB_BACKEND == cluster ]] || bad="$bad MB_BACKEND"
  [[ $MB_DB == "$(mb_db_name "$MB_ID")" ]] || bad="$bad MB_DB"
  [[ $MB_ROLE == "$(mb_role_name "$MB_ID")" ]] || bad="$bad MB_ROLE"
  if [[ $MB_BACKEND == docker ]]; then
    [[ $MB_CONTAINER == "$(mb_container_name "$MB_ID")" ]] || bad="$bad MB_CONTAINER"
  else
    [[ -z $MB_CONTAINER ]] || bad="$bad MB_CONTAINER"
  fi
  mb_is_loopback "$MB_PG_HOST" || bad="$bad MB_PG_HOST"
  # Empty only between creating a container and reading its published port.
  [[ -z $MB_PG_PORT ]] || { mb_is_port "$MB_PG_PORT" && ((MB_PG_PORT != 5432)); } || bad="$bad MB_PG_PORT"
  [[ $MB_BACKEND == docker || -n $MB_PG_PORT ]] || bad="$bad MB_PG_PORT"
  [[ $MB_SU_USER =~ $MB_CRED_RE ]] || bad="$bad MB_SU_USER"
  [[ $MB_SU_PASS =~ $MB_CRED_RE ]] || bad="$bad MB_SU_PASS"
  [[ $MB_SU_DB =~ ^[A-Za-z0-9_]+$ ]] && ! mb_is_scratch_db "$MB_SU_DB" || bad="$bad MB_SU_DB"
  [[ -z $MB_SERVER_PID || $MB_SERVER_PID =~ ^[1-9][0-9]*$ ]] || bad="$bad MB_SERVER_PID"
  [[ -z $MB_SERVER_BIN || $MB_SERVER_BIN == /* ]] || bad="$bad MB_SERVER_BIN"
  if [[ -n $bad ]]; then
    echo "scratch-db: refusing: the state file has malformed values:$bad" >&2
    exit 2
  fi
}

# mb_pid_is_server <pid> <binary> <nonce>: the live process <pid> is the
# server THIS run started: it runs <binary> (its executable is <binary>, or,
# for an interpreted <binary> such as the self-test's stub, its argv[1] is),
# AND its environment holds MEMBENCH_NONCE=<nonce>, which `up` gives only its
# own server. The binary alone is not enough: a later run from the same
# binary directory may have been handed a recycled PID. Guards the kill in
# teardown: only the server this run started is ever signalled, never a
# process found by name.
mb_pid_is_server() {
  local pid=$1 bin=$2 nonce=$3 exe want argv1 environ ok=
  [[ $pid =~ ^[1-9][0-9]*$ && -n $bin ]] && mb_is_nonce "$nonce" || return 1
  exe=$(readlink "/proc/$pid/exe" 2>/dev/null) || return 1
  exe=${exe% (deleted)}
  want=$(readlink -f "$bin" 2>/dev/null) || want=$bin
  if [[ $exe == "$want" ]]; then
    ok=1
  else
    argv1=$(tr '\0' '\n' <"/proc/$pid/cmdline" 2>/dev/null | sed -n 2p)
    [[ -n $argv1 && $(readlink -f "$argv1" 2>/dev/null) == "$want" ]] && ok=1
  fi
  [[ -n $ok ]] || return 1
  # Read whole, then match: piped into `grep -q`, tr could take a SIGPIPE when
  # grep exits on the first match, and pipefail would turn a match into a miss.
  environ=$(tr '\0' '\n' <"/proc/$pid/environ" 2>/dev/null) || return 1
  grep -qxF "MEMBENCH_NONCE=$nonce" <<<"$environ"
}

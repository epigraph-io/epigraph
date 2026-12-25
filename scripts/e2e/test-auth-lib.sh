#!/usr/bin/env bash
# Self-test for the e2e harness's write listener (scripts/e2e/auth-lib.sh) and
# for the probes that use it. No database, no network: `q` is a stub and the
# "server" is a stub script that records what it was started with.
#
# Asserts that:
#   1. e2e_auth_init makes a per-run HS256 secret, a writer agent with its
#      personal group, and a claims:read,claims:write,edges:write,evidence:write
#      bearer for that agent
#      that verifies under the secret, in /oauth/token's claim shape;
#   2. e2e_writer_exec starts the server with the secret in its ENVIRONMENT
#      (never on its argv) and without --allow-unauthenticated-http, whose
#      listener is read-only since backlog 1646c653;
#   3. with E2E_UNAUTH_WRITES (an old binary) it keeps that binary's shape:
#      the unauthenticated listener plus the flag, no secret, no bearer;
#   4. the six probes whose write arms used to run on the unauthenticated
#      listener (backlog dcfec6b6) start their write listener through
#      e2e_writer_exec, send a bearer on every MCP request, and start an
#      unauthenticated listener only where an arm measures it;
#   5. probe-unit-e.sh's PERSONAL-REVOKED arms, whose caller is now the writer,
#      still revoke and watch the SERVER agent (read off `claims.signer_id`),
#      whose provisioning is the path that used to revive a revoked personal
#      membership, and put its row back on every exit path;
#   6. probe-lib.sh turns a failed check into a nonzero exit, and the probes
#      that hold checks end in it and register the human they link to.
#
# Usage: scripts/e2e/test-auth-lib.sh
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
failures=0
pass() { echo "ok   - $1"; }
fail() { echo "FAIL - $1"; failures=$((failures + 1)); }
eq() { if [[ $3 == "$2" ]]; then pass "$1"; else fail "$1: want '$2', got '$3'"; fi; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# A `q` stub answering the statements auth-lib.sh sends, in its output shape.
WRITER_ID=11111111-1111-4111-8111-111111111111
GROUP_ID=22222222-2222-4222-8222-222222222222
q() {
  case "$1" in
    "INSERT INTO agents"*) echo "$WRITER_ID"; echo "INSERT 0 1" ;;
    *epigraph_ensure_personal_group*) echo "$GROUP_ID" ;;
    *"FROM groups WHERE did_key = 'did:epigraph:personal:$WRITER_ID'"*) echo "$GROUP_ID" ;;
    "SELECT gen_random_uuid()") echo 33333333-3333-4333-8333-333333333333 ;;
    *) echo "unexpected statement: $1" >&2; return 1 ;;
  esac
}

# The stub server: records its argv and whether/what EPIGRAPH_JWT_SECRET is.
cat >"$tmp/server" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$@" >"$OUT.argv"
if [ "${EPIGRAPH_JWT_SECRET+set}" = set ]; then printf '%s' "$EPIGRAPH_JWT_SECRET" >"$OUT.secret"; fi
SH
chmod +x "$tmp/server"

# shellcheck source=auth-lib.sh
. "$here/auth-lib.sh"

# --- 1. the writer and its bearer --------------------------------------------
unset E2E_UNAUTH_WRITES
e2e_auth_init t1 >/dev/null
[[ $E2E_JWT_SECRET =~ ^[0-9a-f]{64}$ ]] && pass "per-run secret is 32 random bytes" || fail "secret shape"
eq "writer agent" "$WRITER_ID" "$E2E_WRITER"
eq "writer personal group" "$GROUP_ID" "$E2E_WRITER_GROUP"
eq "curl auth args" "-H|Authorization: Bearer $E2E_WRITER_BEARER" "$(IFS='|'; echo "${E2E_AUTH[*]}")"
verdict=$(SECRET="$E2E_JWT_SECRET" python3 - "$E2E_WRITER_BEARER" <<'PY'
import base64, hashlib, hmac, json, os, sys
head, body, sig = sys.argv[1].split(".")
pad = lambda s: s + "=" * (-len(s) % 4)
want = hmac.new(os.environ["SECRET"].encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
ok = hmac.compare_digest(base64.urlsafe_b64decode(pad(sig)), want)
c = json.loads(base64.urlsafe_b64decode(pad(body)))
h = json.loads(base64.urlsafe_b64decode(pad(head)))
print(ok, h["alg"], c["agent_id"], ",".join(c["scopes"]), c["iss"], c["aud"], c["client_type"],
      c["exp"] > c["iat"])
PY
)
eq "bearer verifies under the run's secret, for the writer" \
  "True HS256 $WRITER_ID claims:read,claims:write,edges:write,evidence:write epigraph epigraph-api human True" "$verdict"

# --- 2. the write listener -----------------------------------------------------
OUT="$tmp/w" e2e_writer_exec "$tmp/server" --agent-key k --listen unix:/s &
wait $!
eq "secret reaches the server's environment" "$E2E_JWT_SECRET" "$(cat "$tmp/w.secret" 2>/dev/null)"
eq "server argv" "--agent-key|k|--listen|unix:/s" "$(paste -sd'|' "$tmp/w.argv")"
grep -qF "$E2E_JWT_SECRET" "$tmp/w.argv" && fail "the secret is on the argv" || pass "the secret is not on the argv"
[ "${EPIGRAPH_JWT_SECRET+set}" = set ] && fail "the secret leaked into the probe's own environment" \
  || pass "the secret stays out of the probe's own environment"

# --- 3. an old binary (E2E_UNAUTH_WRITES) --------------------------------------
E2E_UNAUTH_WRITES=--allow-unauthenticated-writes
e2e_auth_init t3 >/dev/null
eq "old binary: no secret" "" "$E2E_JWT_SECRET"
eq "old binary: no bearer" "0" "${#E2E_AUTH[@]}"
EPIGRAPH_JWT_SECRET=inherited OUT="$tmp/o" e2e_writer_exec "$tmp/server" --listen unix:/s &
wait $!
[ -e "$tmp/o.secret" ] && fail "old binary: an inherited secret reached the server" \
  || pass "old binary: no secret in the server's environment"
eq "old binary: unauthenticated listener with the flag" \
  "--listen|unix:/s|--allow-unauthenticated-http|--allow-unauthenticated-writes" "$(paste -sd'|' "$tmp/o.argv")"
unset E2E_UNAUTH_WRITES

# --- 4. the probes --------------------------------------------------------------
# Code lines only (comments and echo text may name the flag).
code() { grep -vE '^[[:space:]]*#' "$1" | grep -vE '^[[:space:]]*echo '; }
for p in run-e2e.sh probe-tools.sh probe-embed.sh probe-workflow.sh probe-unit-e.sh probe-batch-h.sh; do
  # Captured first: `grep -q` on a pipe would SIGPIPE `code` under pipefail.
  src=$(code "$here/$p")
  grep -qE '^\. "\$E2E/auth-lib\.sh"' <<<"$src" && grep -q 'e2e_auth_init' <<<"$src" \
    && pass "$p sources auth-lib.sh and makes its writer" || fail "$p does not set up the writer"
  grep -q 'e2e_writer_exec "\$BIN"' <<<"$src" \
    && pass "$p starts its write listener through e2e_writer_exec" || fail "$p has no write listener"
  # Every request carries the bearer (E2E_AUTH, or batch-h's BEARER): any
  # curl invocation, whatever its flags or their order.
  bare=$(grep -E '(^|[^[:alnum:]_-])curl[[:space:]]' <<<"$src" | grep -cvE 'E2E_AUTH|BEARER' || true)
  eq "$p: MCP requests without a bearer" 0 "$bare"
  unauth=$(grep -c -- '--allow-unauthenticated-http' <<<"$src" || true)
  case "$p" in
    probe-batch-h.sh) eq "$p: unauthenticated listeners (only unauth_listener's)" 1 "$unauth" ;;
    *) eq "$p: unauthenticated listeners" 0 "$unauth" ;;
  esac
done

# --- 5. probe-unit-e.sh PERSONAL-REVOKED watches the server agent --------------
# The section's code lines (its header is an echo, so it is cut from the file).
sect=$(sed -n '/=== PERSONAL-REVOKED/,/=== RECALL/p' "$here/probe-unit-e.sh" | grep -vE '^[[:space:]]*#')
has() { grep -qF -- "$1" <<<"$sect"; }
has "SA=\$(q \"SELECT signer_id FROM claims WHERE content='Unit E register probe parent'" \
  && pass "unit-e: the server agent is read off the probe write's signer" \
  || fail "unit-e: the server agent is not read off claims.signer_id"
has "(agent_id='\$SA' AND group_id='\$SPG')" \
  && pass "unit-e: each arm revokes the server agent's personal membership" \
  || fail "unit-e: the arms do not revoke the server agent's personal membership"
has "FROM group_memberships WHERE agent_id='\$SA' AND group_id='\$SPG'\"; }" \
  && has 'SAFTER=$(sastate)' && has 'FAIL server agent: its personal membership was REVIVED' \
  && pass "unit-e: each arm asserts the server agent's row is still revoked" \
  || fail "unit-e: no per-arm assertion on the server agent's personal row"
has 'restart:revoked) if [ "$DP" -ge 1 ]' && has 'INCONCLUSIVE server agent' \
  && pass "unit-e: the restart arm passes only when the new process reached the provisioning call" \
  || fail "unit-e: the restart arm can pass without reaching the provisioning call"
has "trap 'restore_personal; kill \$PID" \
  && pass "unit-e: the revoked rows are restored on every exit path" \
  || fail "unit-e: a failed arm leaves the server agent revoked"

# --- 6. probe-lib.sh: a failed check fails the probe -------------------------
run_lib() { bash -c ". '$here/probe-lib.sh'; $1"; }
rc=0; out=$(run_lib 'e2e_check a 1 1; e2e_finish') || rc=$?
eq "probe-lib: passing checks exit 0" "0" "$rc"
rc=0; out=$(run_lib 'e2e_check a 1 2; e2e_check b 1 1; e2e_finish') || rc=$?
eq "probe-lib: one failed check among passes exits 1" "1" "$rc"
[[ $out == *"FAIL: a: want '1', got '2'"* ]] \
  && pass "probe-lib: the FAIL line names the check, the wanted and the read value" \
  || fail "probe-lib: FAIL line is '$out'"
rc=0; out=$(run_lib 'e2e_check_like a "retired link" ""; e2e_finish') || rc=$?
eq "probe-lib: an empty text does not match a pattern" "1" "$rc"
rc=0; out=$(run_lib 'e2e_finish') || rc=$?
[[ $rc == 0 && $out == *"checks: 0 (the arms run only print rows"* ]] \
  && pass "probe-lib: a run without checks says so" || fail "probe-lib: no-check run: rc=$rc '$out'"
for p in probe-operator.sh probe-httpid.sh probe-batch-h.sh probe-http-labels.sh; do
  [[ $(tail -n 1 "$here/$p") == e2e_finish ]] \
    && pass "$p: ends in e2e_finish, so a FAIL is its exit code" \
    || fail "$p: does not end in e2e_finish"
done
for p in probe-operator.sh probe-httpid.sh probe-batch-h.sh; do
  grep -q 'e2e_register_human "' "$here/$p" \
    && pass "$p: registers the human before it links an agent" \
    || fail "$p: links to an unregistered operator"
done

if ((failures)); then
  echo "$failures failure(s)"
  exit 1
fi
echo "all passed"

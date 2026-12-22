# shellcheck shell=bash
# Shared by the e2e probes: checks that FAIL the run, and the registration a
# human needs before an agent can be linked to it.
#
# WHY IT EXISTS. The probes print what the tools answered and what the database
# holds, and most of them left the comparison with the "(expect: ...)" text to
# the reader. Nobody reads a transcript that exits 0, so arms whose fixtures a
# later migration had made impossible went on "passing" while they measured
# nothing: a link that was refused, a foreign key that was never satisfied, a
# BBA counted under a column it had moved out of. A check here prints one PASS
# or FAIL line, and `e2e_finish` turns any FAIL into a nonzero exit.
#
# Source this AFTER defining `q` (the superuser psql helper every probe has).
# `e2e_register_human` also needs E2E_MAINT_DSN (or E2E_SU_DSN).

E2E_CHECKS=0
E2E_FAILURES=0

# e2e_check <what> <want> <got>: equal strings pass.
e2e_check() {
  E2E_CHECKS=$((E2E_CHECKS + 1))
  if [ "$3" = "$2" ]; then
    echo "   PASS: $1"
  else
    E2E_FAILURES=$((E2E_FAILURES + 1))
    echo "   FAIL: $1: want '$2', got '$3'"
  fi
}

# e2e_check_like <what> <ERE> <got>: the text matches the pattern.
e2e_check_like() {
  E2E_CHECKS=$((E2E_CHECKS + 1))
  if printf '%s' "$3" | grep -qE -- "$2"; then
    echo "   PASS: $1"
  else
    E2E_FAILURES=$((E2E_FAILURES + 1))
    echo "   FAIL: $1: want /$2/, got '$3'"
  fi
}

# e2e_finish: the last command of a probe. Prints the tally and exits 1 on any
# FAIL. A run of arms that hold no check says so instead of claiming a pass.
e2e_finish() {
  echo
  if [ "$E2E_CHECKS" -eq 0 ]; then
    echo "### checks: 0 (the arms run only print rows: read them)"
  else
    echo "### checks: $E2E_CHECKS, failed: $E2E_FAILURES"
  fi
  [ "$E2E_FAILURES" -eq 0 ] || exit 1
  exit 0
}

# e2e_register_human <agent>: make the agent a registered human operator, as an
# operator does before linking anything to it (migration 122: a live
# `human_operators` row and an active human OAuth client are both required, or
# every link function refuses). Reuses the agent's active human client when it
# has one. Prints the client's id; returns nonzero, with the database's reason
# on stderr, when the registration was refused.
e2e_register_human() {
  local agent="$1" client out
  client="$(q "SELECT id FROM oauth_clients WHERE agent_id = '$agent' AND client_type = 'human' AND status = 'active' LIMIT 1" | head -1)"
  if [ -z "$client" ]; then
    client="$(q "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, granted_scopes, status, agent_id)
                 VALUES (gen_random_uuid(), 'e2e-human-' || gen_random_uuid(), 'e2e human operator', 'human',
                         ARRAY['claims:read','claims:write'], ARRAY['claims:read','claims:write'], 'active', '$agent')
                 RETURNING id" | head -1)"
  fi
  out="$(psql "${E2E_MAINT_DSN:-$E2E_SU_DSN}" -X -tA -v ON_ERROR_STOP=1 \
           -c "SELECT created_by FROM public.epigraph_register_human_operator('$agent', 'e2e probe operator', '$client')" 2>&1)" \
    || { echo "e2e_register_human: $out" >&2; return 1; }
  printf '%s' "$client"
}

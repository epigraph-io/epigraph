#!/usr/bin/env bash
# HTTP arm: PATCH /api/v1/claims/:id/labels on the real `server` binary, as the
# real least-privilege role, on both schema configurations.
#
#   ./probe-http-labels.sh <epigraph-api server binary> <label> <a|b>
#
# WHY THIS PROBE EXISTS. Every other script in this directory drives the MCP
# binary; nothing drove an HTTP write route under a role RLS filters. The
# in-process API tests cannot: they connect as a superuser, and
# `epigraph_bypass()` keys on `session_user`, so every write they make is
# admitted whatever the route stamps. This is the only place the route's
# config-A behaviour is observable.
#
# Callers (JWTs minted here, HS256, with a secret generated per run):
#   OWNER  claims:write, the author of the OWN claims
#   ADMIN  claims:write + claims:admin, a writer of no group but its own
#   PEER   claims:write, neither
#   RADMIN claims:write + claims:admin, a READER (not a writer) of the team group
#          whose claims WRITER authored. The discriminator for authority
#          lending: stamped with the author's viewer, RADMIN could relabel the
#          team's private claims although its own role there is read-only.
#   NOGRANT claims:write + claims:admin in the TOKEN, but no oauth_clients row
#          granting it (batch H-b, D2: migration 111 re-checks the grant on the
#          token's client record, so this admin is refused and nothing lands).
#
# ADMIN and RADMIN each get an ACTIVE oauth_clients row whose id is the token's
# `sub` and which grants claims:admin, bound to the agent: the record
# `oauth/token.rs` mints an admin token from. Since batch H-b an admin write into
# a group the admin cannot write goes through the AUDITED ADMIN PATH, and the
# `audit=` column counts that admin's `claims.admin_write` security events.
#
# Rows (every one seeded through the SU DSN, then relabelled once):
#   own-public       OWNER's claim, public, owned by OWNER's personal group
#   own-private      OWNER's claim, visibility=group, same owner
#   other-public     STRANGER's claim, public, owned by STRANGER's personal group
#   foreign-private  STRANGER's claim, visibility=group, owned by a team group
#                    ADMIN is not in
#   world-public     STRANGER's claim, public, owned by the WORLD group, which no
#                    viewer can write
# The PATCH lines (batch H-b review) drive `PATCH /api/v1/claims/:id` with
# `add_labels: [tag, "resolved"]` and a properties merge on fresh own /
# world-owned / other-agent claims: an admin into a group it cannot write must
# land THROUGH THE AUDITED PATH (audit=1, principal=ADMIN), never bare.
# Each line prints the HTTP status AND whether the label is on the row
# afterwards, read back through the SU DSN: a 200 over an unchanged row and an
# error over a changed one are both failures that only the row reveals.
#
# --- credentials come from the environment, never from this file -------------
# Required:
#   E2E_SU_DSN   superuser DSN with DDL rights on the throwaway DB.
#   E2E_APP_DSN  the least-privilege application DSN the server connects as.
#                MUST be a role with rolbypassrls=false, or every arm is vacuous.
# Optional:
#   (No maintenance DSN: under operator decision D9 the API server refuses to
#   start when MAINTENANCE_DATABASE_URL is set, so this probe unsets it.)
#   E2E_HTTP_PORT  port for the server under test. Default 18097.
: "${E2E_SU_DSN:?set E2E_SU_DSN (superuser DSN for the throwaway e2e database)}"
: "${E2E_APP_DSN:?set E2E_APP_DSN (least-privilege app DSN; rolbypassrls MUST be false)}"
# shellcheck source=dsn-guard.sh
. "$(cd "$(dirname "$0")" && pwd)/dsn-guard.sh"
E2E_SU_PW="$(printf '%s' "$E2E_SU_DSN" | sed -E 's#.*://[^:]+:([^@]*)@.*#\1#')"
E2E_SU_USER="$(printf '%s' "$E2E_SU_DSN" | sed -E 's#.*://([^:]+):.*#\1#')"
E2E_DB="$(printf '%s' "$E2E_SU_DSN" | sed -E 's#.*/([^/?]+)$#\1#')"
PORT="${E2E_HTTP_PORT:-18097}"
# -----------------------------------------------------------------------------
set -uo pipefail
BIN="${1:?usage: probe-http-labels.sh <server binary> <label> <a|b>}"
LABEL="${2:?label}"
CFG="${3:?a|b}"
command -v python3 >/dev/null || { echo "probe-http-labels.sh needs python3 to mint JWTs" >&2; exit 2; }
E2E="$(cd "$(dirname "$0")" && pwd)"
LOG="$E2E/hl.$LABEL.log"
PROVIDERS="$E2E/.hl.providers.$LABEL.toml"

# -q: an INSERT ... RETURNING would otherwise print its command tag after the id.
q() { PGPASSWORD="$E2E_SU_PW" psql -h "$E2E_SU_HOST" -p "$E2E_SU_PORT" -U "$E2E_SU_USER" -d "$E2E_DB" -X -qtA -c "$1"; }

# shellcheck source=probe-lib.sh
. "$E2E/probe-lib.sh"

echo "### binary: $BIN"
LOCKFIFO="$E2E/.hllock.$LABEL"
rm -f "$LOCKFIFO"; mkfifo "$LOCKFIFO"
PGPASSWORD="$E2E_SU_PW" psql -h "$E2E_SU_HOST" -p "$E2E_SU_PORT" -U "$E2E_SU_USER" -d "$E2E_DB" -qtA \
  -c "SELECT pg_advisory_lock(918273645);" -f "$LOCKFIFO" >/dev/null 2>&1 &
LOCKPID=$!
exec 9>"$LOCKFIFO"
PID=""
cleanup() {
  [ -n "$PID" ] && kill "$PID" 2>/dev/null; wait "$PID" 2>/dev/null
  exec 9>&-; wait $LOCKPID 2>/dev/null; rm -f "$LOCKFIFO" "$PROVIDERS"
}
trap cleanup EXIT
echo "### serialized on advisory lock 918273645"

"$E2E/set-config.sh" "$CFG" >/dev/null 2>&1
echo "### $(q "SELECT 'config: ' || CASE WHEN EXISTS(SELECT 1 FROM pg_policy WHERE polname='claims_privacy') THEN 'B (prod-faithful)' ELSE 'A (clean series)' END")"
q "TRUNCATE claims, evidence, edges, reasoning_traces, mass_functions, claim_frames,
           recall_events, challenges, events, workflows, papers CASCADE;" >/dev/null 2>&1
echo "### app role: $(PGCONNECT_TIMEOUT=5 psql "$E2E_APP_DSN" -X -tA -c "SELECT current_user || ' session_user=' || session_user || ' bypass=' || epigraph_bypass()::text" 2>&1 | head -1)"

# ── seed ──
# An agent with its personal group and an admin membership, the shape
# AgentRepository::ensure_personal_group produces. Prints "<agent> <group>".
seed_agent() {
  local a
  a="$(q "INSERT INTO agents (id, public_key, agent_type)
          VALUES (gen_random_uuid(), sha256(gen_random_uuid()::text::bytea), 'system') RETURNING id")"
  local g
  g="$(q "INSERT INTO groups (display_name, did_key, public_key, kind, created_by_agent_id)
          VALUES ('hl:$1:$a', 'did:epigraph:personal:$a', ''::bytea, 'personal', '$a') RETURNING id")"
  q "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role)
     VALUES ('$g', '$a', ''::bytea, 0, 'admin')" >/dev/null
  echo "$a $g"
}
read -r OWNER OWNER_G <<<"$(seed_agent owner)"
read -r ADMIN _ADMIN_G <<<"$(seed_agent admin)"
read -r PEER _PEER_G <<<"$(seed_agent peer)"
read -r STRANGER STRANGER_G <<<"$(seed_agent stranger)"
TEAM_G="$(q "INSERT INTO groups (display_name, did_key, public_key, kind)
             VALUES ('hl team $LABEL', 'did:test:hl:' || gen_random_uuid(), decode(repeat('ab', 32), 'hex'), 'team')
             RETURNING id")"
WORLD_G="$(q "SELECT id FROM groups WHERE kind = 'world' LIMIT 1")"
claim() {  # $1 author, $2 visibility, $3 owner group, $4 tag
  q "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, visibility, owner_group_id, labels)
     VALUES (gen_random_uuid(), 'hl $4 $LABEL', sha256(('hl $4 ' || gen_random_uuid())::bytea), 0.6, '$1', true, '$2', '$3', ARRAY[]::text[])
     RETURNING id"
}
C_OWN_PUB="$(claim "$OWNER" public "$OWNER_G" own-public)"
C_OWN_PRIV="$(claim "$OWNER" group "$OWNER_G" own-private)"
C_OTHER_PUB="$(claim "$STRANGER" public "$STRANGER_G" other-public)"
C_FOREIGN_PRIV="$(claim "$STRANGER" group "$TEAM_G" foreign-private)"
C_WORLD_PUB="$(claim "$STRANGER" public "$WORLD_G" world-public)"
read -r RADMIN _RADMIN_G <<<"$(seed_agent radmin)"
read -r WRITER _WRITER_G <<<"$(seed_agent writer)"
q "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role)
   VALUES ('$TEAM_G', '$WRITER', ''::bytea, 0, 'writer'), ('$TEAM_G', '$RADMIN', ''::bytea, 0, 'reader')" >/dev/null
C_TEAM_PRIV="$(claim "$WRITER" group "$TEAM_G" team-private)"
C_TEAM_PUB="$(claim "$WRITER" public "$TEAM_G" team-public)"
for c in "$C_OWN_PUB" "$C_OWN_PRIV" "$C_OTHER_PUB" "$C_FOREIGN_PRIV" "$C_WORLD_PUB" "$C_TEAM_PRIV" "$C_TEAM_PUB"; do
  [ -n "$c" ] || { echo "FAIL: a seed claim was not written"; exit 1; }
done

# ── server ──
SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
: > "$PROVIDERS"
: > "$LOG"
env -u EPIGRAPH_ALLOW_INSECURE_SECRET -u MAINTENANCE_DATABASE_URL \
  DATABASE_URL="$E2E_APP_DSN" \
  EPIGRAPH_JWT_SECRET="$SECRET" EPIGRAPH_ENV=test \
  EPIGRAPH_PROVIDERS_CONFIG="$PROVIDERS" EPIGRAPH_PORT="$PORT" EPIGRAPH_METRICS_ADDR=127.0.0.1:0 \
  OPENAI_API_KEY= RUST_LOG=warn "$BIN" >> "$LOG" 2>&1 &
PID=$!
for _ in $(seq 1 60); do
  curl -s -o /dev/null "http://127.0.0.1:$PORT/health" && break
  kill -0 "$PID" 2>/dev/null || break
  sleep 1
done
curl -s -o /dev/null "http://127.0.0.1:$PORT/health" || { echo "FAIL: server never answered"; tail -30 "$LOG"; exit 1; }

# HS256 over EpiGraphClaims (crates/epigraph-auth). iat/nbf are backdated: the
# validator's leeway is 0.
mint() {  # $1 agent id, $2 scopes (comma-separated)
  SECRET="$SECRET" python3 - "$1" "$2" <<'PY'
import base64, hashlib, hmac, json, os, sys, time, uuid
agent, scopes = sys.argv[1], sys.argv[2].split(",")
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
now = int(time.time()) - 2
claims = {"sub": agent, "iss": "epigraph", "aud": "epigraph-api", "exp": now + 3600,
          "iat": now, "nbf": now, "jti": str(uuid.uuid4()), "scopes": scopes,
          "client_type": "service", "owner_id": agent, "agent_id": agent}
head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
body = b64(json.dumps(claims).encode())
sig = hmac.new(os.environ["SECRET"].encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
print(f"{head}.{body}.{b64(sig)}")
PY
}
# The admin grants (see the header). The row's id is the token's `sub`.
for A in "$ADMIN" "$RADMIN"; do
  q "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, granted_scopes, status, agent_id)
     VALUES ('$A', 'hl-admin-$A', 'hl admin', 'human', ARRAY['claims:read','claims:write','claims:admin'],
             ARRAY['claims:read','claims:write','claims:admin'], 'active', '$A')" >/dev/null
done
# The owner's client. A token's `sub` is always an oauth_clients row, and PATCH
# /claims/:id records it in provenance_log (a foreign key): without the row the
# owner's own patch answered 500 for that reason alone.
q "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, granted_scopes, status, agent_id)
   VALUES ('$OWNER', 'hl-owner-$OWNER', 'hl owner', 'human', ARRAY['claims:read','claims:write'],
           ARRAY['claims:read','claims:write'], 'active', '$OWNER')" >/dev/null
read -r NOGRANT _NOGRANT_G <<<"$(seed_agent nogrant)"
T_OWNER="$(mint "$OWNER" claims:read,claims:write)"
T_NOGRANT="$(mint "$NOGRANT" claims:read,claims:write,claims:admin)"
T_ADMIN="$(mint "$ADMIN" claims:read,claims:write,claims:admin)"
T_PEER="$(mint "$PEER" claims:read,claims:write)"
T_RADMIN="$(mint "$RADMIN" claims:read,claims:write,claims:admin)"

# ── probe ──
# One line per case: HTTP status, then whether the label landed on the row.
case_() {  # $1 case name, $2 token, $3 claim, $4 expected "status landed audits"
  local tag="hl-$1" status landed
  status="$(curl -s -o "$E2E/.hl.body.$LABEL" -w '%{http_code}' -X PATCH \
    -H "Authorization: Bearer $2" -H 'Content-Type: application/json' \
    "http://127.0.0.1:$PORT/api/v1/claims/$3/labels" -d "{\"add\":[\"$tag\"]}")"
  landed="$(q "SELECT '$tag' = ANY(labels) FROM claims WHERE id = '$3'")"
  audits="$(q "SELECT count(*) FROM security_events WHERE event_type = 'claims.admin_write' AND details->>'claim_id' = '$3'")"
  printf '%-36s status=%s label_on_row=%s audit=%s  %s\n' "$1" "$status" "$landed" "$audits" \
    "$(head -c 140 "$E2E/.hl.body.$LABEL" | tr '\n' ' ')"
  e2e_check "PATCH labels $1" "$4" "$status $landed $audits"
}
case_ owner/own-public        "$T_OWNER" "$C_OWN_PUB" "200 t 0"
case_ owner/own-private       "$T_OWNER" "$C_OWN_PRIV" "200 t 0"
case_ admin/other-public      "$T_ADMIN" "$C_OTHER_PUB" "200 t 1"
case_ admin/foreign-private   "$T_ADMIN" "$C_FOREIGN_PRIV" "404 f 0"
case_ admin/world-public      "$T_ADMIN" "$C_WORLD_PUB" "200 t 1"
case_ reader-admin/team-private "$T_RADMIN" "$C_TEAM_PRIV" "200 t 1"
case_ reader-admin/team-public  "$T_RADMIN" "$C_TEAM_PUB" "200 t 1"
case_ peer/other-public       "$T_PEER"  "$C_OTHER_PUB" "403 f 1"
case_ nogrant-admin/team-public "$T_NOGRANT" "$C_TEAM_PUB" "403 f 1"

# PATCH /api/v1/claims/:id (batch H-b review, compat-and-R3 MEDIUM). The review
# measured an admin's `add_labels: [tag, "resolved"]` here on config B landing on
# a world-owned claim with NO audit row (the route wrote on the unstamped pool,
# admitted by the orphan policy). Since the fix a claims:admin write into a
# group the admin cannot write takes the audited admin path, as /labels does.
# Fresh claims, so the /labels cases above do not pre-populate the audit count.
C_P_WORLD="$(claim "$STRANGER" public "$WORLD_G" patch-world-public)"
C_P_OTHER="$(claim "$STRANGER" public "$STRANGER_G" patch-other-public)"
C_P_OWN="$(claim "$OWNER" public "$OWNER_G" patch-own-public)"
pcase() {  # $1 case name, $2 token, $3 claim, $4 expected "status landed audits principal"
  local tag="hlp-$1" status landed
  status="$(curl -s -o "$E2E/.hl.body.$LABEL" -w '%{http_code}' -X PATCH \
    -H "Authorization: Bearer $2" -H 'Content-Type: application/json' \
    "http://127.0.0.1:$PORT/api/v1/claims/$3" -d "{\"add_labels\":[\"$tag\",\"resolved\"],\"properties\":{\"hlp\":1}}")"
  landed="$(q "SELECT '$tag' = ANY(labels) AND 'resolved' = ANY(labels) FROM claims WHERE id = '$3'")"
  audits="$(q "SELECT count(*) FROM security_events WHERE event_type = 'claims.admin_write' AND details->>'claim_id' = '$3'")"
  principal="$(q "SELECT CASE details->>'admin_agent_id' WHEN '$ADMIN' THEN 'ADMIN' ELSE COALESCE(details->>'admin_agent_id','-') END FROM security_events WHERE event_type = 'claims.admin_write' AND details->>'claim_id' = '$3' ORDER BY created_at DESC LIMIT 1")"
  printf 'PATCH %-30s status=%s label_on_row=%s audit=%s principal=%s  %s\n' "$1" "$status" "$landed" "$audits" "${principal:--}" \
    "$(head -c 120 "$E2E/.hl.body.$LABEL" | tr '\n' ' ')"
  e2e_check "PATCH claim $1" "$4" "$status $landed $audits ${principal:--}"
}
pcase owner/own-public        "$T_OWNER"   "$C_P_OWN" "200 t 0 -"
pcase admin/world-public      "$T_ADMIN"   "$C_P_WORLD" "200 t 1 ADMIN"
pcase admin/other-public      "$T_ADMIN"   "$C_P_OTHER" "200 t 1 ADMIN"
pcase nogrant-admin/other-public "$T_NOGRANT" "$C_P_OTHER" "403 f 1 ADMIN"
pcase peer/other-public       "$T_PEER"    "$C_P_OTHER" "403 f 1 ADMIN"

# PUT /api/v1/claims/:id by claims:admin across groups: NOT on the audited path
# (an open D2 gap; README R3 item 2). Printed so the gap stays measured: the
# expected shape on B is 200 with the property on the row and audit=0.
C_PUT_OTHER="$(claim "$STRANGER" public "$STRANGER_G" put-other-public)"
status="$(curl -s -o "$E2E/.hl.body.$LABEL" -w '%{http_code}' -X PUT \
  -H "Authorization: Bearer $T_ADMIN" -H 'Content-Type: application/json' \
  "http://127.0.0.1:$PORT/api/v1/claims/$C_PUT_OTHER" -d '{"properties":{"hlput":1}}')"
printf 'PUT   %-30s status=%s prop_on_row=%s audit=%s  %s\n' admin/other-public "$status" \
  "$(q "SELECT properties ? 'hlput' FROM claims WHERE id = '$C_PUT_OTHER'")" \
  "$(q "SELECT count(*) FROM security_events WHERE event_type = 'claims.admin_write' AND details->>'claim_id' = '$C_PUT_OTHER'")" \
  "$(head -c 100 "$E2E/.hl.body.$LABEL" | tr '\n' ' ')"
# Config A has no orphan policy, so there the database refuses it outright.
[ "$CFG" = a ] && e2e_check "PUT claim admin/other-public is refused on config A" "403 f" \
  "$status $(q "SELECT properties ? 'hlput' FROM claims WHERE id = '$C_PUT_OTHER'")"
rm -f "$E2E/.hl.body.$LABEL"

e2e_finish

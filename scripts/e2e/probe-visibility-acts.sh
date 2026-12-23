#!/usr/bin/env bash
# Share and publicize through BOTH real servers (docs/tenancy/share-with-team.md).
#
#   ./probe-visibility-acts.sh <epigraph-mcp-full binary> <epigraph-api server binary> <label>
#
# Starts `epigraph-mcp-full` (unix socket) and the `server` binary (loopback
# TCP) on one throwaway database, both logged in as E2E_APP_DSN and both
# verifying the same per-run HS256 secret, and drives the acts with bearers for
# real principals. Claims are written, superseded, read and moved through the
# servers; the superuser DSN only seeds identities and states no tool makes
# (a sealed row, a rejected proposal) and reads the verdict back.
#
# People and agents, fresh per run:
#   PAT    a registered person, admin of TEAM
#   SAM    a registered person, reader of TEAM (the teammate who opens things)
#   NEW    a signed-in person nobody registered, admin of TEAM
#   BOT    an agent PAT operates (a recorded operator link), on its own stdio
#          server: an operated agent has no authority over HTTP
#
# Arms (each check fails the run):
#   GATE   only PAT's own sign-in moves anything: NEW and an agent client's
#          token naming PAT are refused by both servers for both acts, BOT over
#          stdio; no row or audit record changes. BOT's bearer and a delegated
#          run token whose delegation is not live never reach the acts (a live
#          one is `only_a_persons_own_token_shares_or_publicizes`'s).
#   SHARE  PAT shares a note BOT wrote in PAT's private space; SAM cannot open
#          it before and can after, on both servers.
#   HOLD   a share is refused, naming why, for a claim with sealed evidence and
#          for a rejected proposal; an unreviewed proposal may be shared but
#          not published; a second reader of the private space who is not in
#          the team stops the share.
#   PUBLISH PAT publishes a team claim over HTTP; NEW and SAM read it.
#   PREVIEW a call that does not say dry_run changes nothing on either server
#          and says how to go ahead.
#   HISTORY a claim superseded over MCP is shared with its earlier version:
#          SAM opens both, the audit names both, and the `undo` the answer
#          carries, sent back as it stands, returns both; SAM then opens
#          neither. hull: false leaves the earlier version and says so. An
#          earlier version in another team PAT reads refuses the share; one
#          PAT cannot read is not mentioned.
#   UNDO   PAT shares and publishes a claim SAM wrote, then takes each back,
#          one per server; SAM, its author, cannot, and neither can an agent
#          client's token naming PAT. A claim an outsider challenged stays
#          public.
#   TWICE  two simultaneous shares of one claim: one moves it, the other is
#          refused, and there is one audit record.
#
# Needs python3, curl and psql. Uses no OPENAI key.

# --- credentials come from the environment, never from this file -------------
: "${E2E_SU_DSN:?set E2E_SU_DSN (superuser DSN for the throwaway e2e database)}"
: "${E2E_APP_DSN:?set E2E_APP_DSN (least-privilege app DSN; rolbypassrls MUST be false)}"
# shellcheck source=dsn-guard.sh
. "$(cd "$(dirname "$0")" && pwd)/dsn-guard.sh"
E2E_SU_PW="$(printf '%s' "$E2E_SU_DSN" | sed -E 's#.*://[^:]+:([^@]*)@.*#\1#')"
E2E_SU_USER="$(printf '%s' "$E2E_SU_DSN" | sed -E 's#.*://([^:]+):.*#\1#')"
E2E_DB="$(printf '%s' "$E2E_SU_DSN" | sed -E 's#.*/([^/?]+)$#\1#')"
# -----------------------------------------------------------------------------
set -uo pipefail
MCP_BIN="${1:?usage: probe-visibility-acts.sh <mcp binary> <api server binary> <label>}"
API_BIN="${2:?api server binary}"
LABEL="${3:?label}"
PORT="${E2E_HTTP_PORT:-18098}"
E2E="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
SOCK="$WORK/mcp.sock"

q() { PGPASSWORD="$E2E_SU_PW" psql -h "$E2E_SU_HOST" -p "$E2E_SU_PORT" -U "$E2E_SU_USER" -d "$E2E_DB" -X -qtA -c "$1"; }

# shellcheck source=probe-lib.sh
. "$E2E/probe-lib.sh"
# shellcheck source=auth-lib.sh
. "$E2E/auth-lib.sh"

LOCKFIFO="$WORK/lock"
mkfifo "$LOCKFIFO"
PGPASSWORD="$E2E_SU_PW" psql -h "$E2E_SU_HOST" -p "$E2E_SU_PORT" -U "$E2E_SU_USER" -d "$E2E_DB" -qtA \
  -c "SELECT pg_advisory_lock(918273645);" -f "$LOCKFIFO" >/dev/null 2>&1 &
LOCKPID=$!
exec 9>"$LOCKFIFO"
MCP_PID=""
API_PID=""
cleanup() {
  [ -n "$MCP_PID" ] && kill "$MCP_PID" 2>/dev/null
  [ -n "$API_PID" ] && kill "$API_PID" 2>/dev/null
  exec 9>&-
  wait 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

BYPASS="$(psql "$E2E_APP_DSN" -X -tA -c "SELECT current_user || ' ' || epigraph_bypass()::text" 2>&1 | head -1)"
e2e_check "CALIBRATION: the servers' login is the restricted role" "epigraph_app false" "$BYPASS"

# ── identities ──
e2e_auth_init "$LABEL"
[ -n "${E2E_JWT_SECRET:-}" ] || { echo "FAIL: this probe needs bearers (unset E2E_UNAUTH_WRITES)"; exit 1; }
home_of() { q "SELECT id FROM groups WHERE did_key = 'did:epigraph:personal:$1'"; }
PAT="$(e2e_new_agent "pat $LABEL")"
SAM="$(e2e_new_agent "sam $LABEL")"
NEW="$(e2e_new_agent "new $LABEL")"
PAT_CLIENT="$(e2e_register_human "$PAT")" || exit 1
SAM_CLIENT="$(e2e_register_human "$SAM")" || exit 1
PAT_HOME="$(home_of "$PAT")"
new_team() {  # <name>; PAT its admin
  local g
  g="$(q "INSERT INTO groups (display_name, did_key, public_key, kind)
          VALUES ('$1 $LABEL', 'did:e2e:team:' || gen_random_uuid(), decode(repeat('ab', 32), 'hex'), 'team')
          RETURNING id")"
  q "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role)
     VALUES ('$g', '$PAT', ''::bytea, 0, 'admin')" >/dev/null
  printf '%s' "$g"
}
join() {  # <group> <agent> <role>
  q "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role)
     VALUES ('$1', '$2', ''::bytea, 0, '$3')" >/dev/null
}
TEAM="$(new_team "probe team")"
join "$TEAM" "$SAM" reader
join "$TEAM" "$NEW" admin

S=claims:read,claims:write
T_PAT="$(e2e_mint "$PAT_CLIENT" "$PAT" $S)"
T_SAM="$(e2e_mint "$SAM_CLIENT" "$SAM" $S)"
T_NEW="$(e2e_mint "$(q 'SELECT gen_random_uuid()')" "$NEW" $S)"
T_PAT_AGENT="$(e2e_mint "$(q 'SELECT gen_random_uuid()')" "$PAT" $S agent)"
# PAT's token as a delegated run carries it: the same claims plus `dlg`.
T_PAT_RUN="$(SECRET="$E2E_JWT_SECRET" python3 - "$T_PAT" <<'PY'
import base64, hashlib, hmac, json, os, sys, uuid
h, b, _ = sys.argv[1].split(".")
c = json.loads(base64.urlsafe_b64decode(b + "=" * (-len(b) % 4)))
c["dlg"] = str(uuid.uuid4()); c["jti"] = str(uuid.uuid4())
b = base64.urlsafe_b64encode(json.dumps(c).encode()).rstrip(b"=").decode()
s = hmac.new(os.environ["SECRET"].encode(), f"{h}.{b}".encode(), hashlib.sha256).digest()
print(f"{h}.{b}." + base64.urlsafe_b64encode(s).rstrip(b"=").decode())
PY
)"

# ── servers ──
new_key() { python3 -c 'import secrets; print(secrets.token_hex(32))'; }
AGENT_KEY="$(new_key)"
: > "$WORK/providers.json"
env -u MAINTENANCE_DATABASE_URL -u EPIGRAPH_OPERATOR_ID -u EPIGRAPH_MCP_EXTENSIONS \
  DATABASE_URL="$E2E_APP_DSN" EPIGRAPH_JWT_SECRET="$E2E_JWT_SECRET" OPENAI_API_KEY= \
  EPIGRAPH_MCP_AGENT_KEY="$AGENT_KEY" RUST_LOG=warn \
  "$MCP_BIN" --listen "unix:$SOCK" > "$WORK/mcp.log" 2>&1 &
MCP_PID=$!
env -u EPIGRAPH_ALLOW_INSECURE_SECRET -u MAINTENANCE_DATABASE_URL \
  DATABASE_URL="$E2E_APP_DSN" EPIGRAPH_JWT_SECRET="$E2E_JWT_SECRET" EPIGRAPH_ENV=test \
  EPIGRAPH_PROVIDERS_CONFIG="$WORK/providers.json" EPIGRAPH_PORT="$PORT" \
  EPIGRAPH_METRICS_ADDR=127.0.0.1:0 OPENAI_API_KEY= RUST_LOG=warn \
  "$API_BIN" > "$WORK/api.log" 2>&1 &
API_PID=$!
for _ in $(seq 1 60); do
  [ -S "$SOCK" ] && curl -s -o /dev/null "http://127.0.0.1:$PORT/health" && break
  kill -0 "$MCP_PID" 2>/dev/null && kill -0 "$API_PID" 2>/dev/null || break
  sleep 0.5
done
if ! [ -S "$SOCK" ] || ! curl -s -o /dev/null "http://127.0.0.1:$PORT/health"; then
  echo "FAIL: a server never answered"; tail -n 20 "$WORK/mcp.log" "$WORK/api.log"; exit 1
fi

# ── calls ──
# mcp <bearer> <tool> <json arguments>: one session per call. Prints
# "ok <the tool's JSON>" or "refused <the error text>".
mcp() {
  local h=(-H "Authorization: Bearer $1" -H Content-Type:application/json
           -H Accept:application/json,text/event-stream) sid head
  head="$(mktemp -p "$WORK")"
  curl -s --unix-socket "$SOCK" "${h[@]}" -X POST http://localhost/mcp -D "$head" -o /dev/null \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}'
  sid="$(grep -i '^mcp-session-id:' "$head" | tr -d '\r' | cut -d' ' -f2)"
  curl -s --unix-socket "$SOCK" "${h[@]}" -H "mcp-session-id: $sid" -X POST http://localhost/mcp \
    -d '{"jsonrpc":"2.0","method":"notifications/initialized"}' >/dev/null
  python3 -c 'import json,sys; print(json.dumps({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":sys.argv[1],"arguments":json.loads(sys.argv[2])}}))' "$2" "$3" \
    | curl -s --unix-socket "$SOCK" "${h[@]}" -H "mcp-session-id: $sid" -X POST http://localhost/mcp -d @- \
    | tool_answer
}
tool_answer() {
  python3 -c '
import json, sys
for line in sys.stdin:
    line = line.strip()
    if line.startswith("data: "): line = line[6:]
    if not line.startswith("{"): continue
    m = json.loads(line)
    if m.get("id") != 3: continue
    if "error" in m: print("refused", " ".join(m["error"]["message"].split())); break
    r = m["result"]; text = r["content"][0]["text"] if r.get("content") else ""
    print("refused" if r.get("isError") else "ok", " ".join(text.split())); break
else: print("refused no answer")'
}
# rest <bearer> <method> <path> [json body]: prints "<status> <body>".
rest() {
  local body
  body="$(mktemp -p "$WORK")"
  printf '%s ' "$(curl -s -o "$body" -w '%{http_code}' -X "$2" -H "Authorization: Bearer $1" \
    -H Content-Type:application/json "http://127.0.0.1:$PORT$3" ${4:+-d "$4"})"
  tr '\n' ' ' < "$body"
}
status() { printf '%s' "${1%% *}"; }
# field <"ok {json}" or "200 {json}"> <python expression over d>
field() {
  printf '%s' "${1#* }" | python3 -c 'import json,sys; d=json.load(sys.stdin); v=eval(sys.argv[1]); print(v if isinstance(v,str) else json.dumps(v,sort_keys=True))' "$2" 2>&1 | tail -1
}
# stdio <agent key> <tool> <json arguments>: one stdio server, one call.
stdio() {
  { printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}'
    sleep 1
    printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/initialized"}'
    printf '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"%s","arguments":%s}}\n' "$2" "$3"
    sleep 4
  } | env -u EPIGRAPH_OPERATOR_ID -u EPIGRAPH_MCP_EXTENSIONS -u MAINTENANCE_DATABASE_URL OPENAI_API_KEY= \
        RUST_LOG=warn EPIGRAPH_MCP_AGENT_KEY="$1" "$MCP_BIN" --database-url "$E2E_APP_DSN" 2>/dev/null \
    | tool_answer
}
note_args() {
  printf '{"content":"%s %s %s","methodology":"extraction","evidence_data":"e2e","evidence_type":"empirical","confidence":0.7,"novelty_threshold":0.0,"visibility":"private"}' \
    "$1" "$LABEL" "$(q 'SELECT gen_random_uuid()')"
}
note() {  # <bearer> <content>: a private claim through submit_claim; prints its id
  field "$(mcp "$1" submit_claim "$(note_args "$2")")" 'd["claim_id"]'
}
where() { q "SELECT visibility::text || ' ' || CASE owner_group_id WHEN '$PAT_HOME' THEN 'pat' WHEN '$TEAM' THEN 'team' ELSE 'elsewhere' END FROM claims WHERE id = '$1'"; }
audits() { q "SELECT count(*) FROM security_events WHERE event_type IN ('claim.shared_with_team','claim.publicized')"; }
share_args() { printf '{"claim_ids":["%s"],"group_id":"%s","dry_run":false,"reason":"e2e"}' "$1" "${2:-$TEAM}"; }
publish_args() { printf '{"claim_ids":["%s"],"dry_run":false,"reason":"e2e"}' "$1"; }
SHARE=/api/v1/claims/share-with-team
PUBLISH=/api/v1/claims/publicize

# ---------------------------------------------------------------------------
echo; echo "=== GATE: only a registered person's own sign-in moves a claim ==="
GATED="$(note "$T_PAT" "pat's draft")"
BOT_KEY="$(new_key)"
BOT="$(q "SELECT agent_id FROM claims WHERE id = '$(field "$(stdio "$BOT_KEY" submit_claim "$(note_args "bot before the link")")" 'd["claim_id"]')'")"
psql "${E2E_MAINT_DSN:-$E2E_SU_DSN}" -X -qtA -v ON_ERROR_STOP=1 \
  -c "SELECT public.epigraph_link_operator('$BOT', '$PAT')" >/dev/null \
  || { echo "FAIL: the operator link was not recorded"; exit 1; }
T_BOT="$(e2e_mint "$(q 'SELECT gen_random_uuid()')" "$BOT" $S agent)"
BOTS="$(field "$(stdio "$BOT_KEY" submit_claim "$(note_args "bot's draft")")" 'd["claim_id"]')"
e2e_check "CALIBRATION: pat's private note is in pat's space" "group pat" "$(where "$GATED")"
e2e_check "CALIBRATION: bot's private note is in pat's space" "group pat" "$(where "$BOTS")"
NEWS="$(note "$T_NEW" "new's draft")"
BEFORE="$(audits)"
gate() {  # <who> <bearer> <claim>
  local want="$(where "$3")"
  e2e_check_like "$1: share over MCP" '^refused .*registered person' "$(mcp "$2" share_claims_with_team "$(share_args "$3")")"
  e2e_check_like "$1: publicize over MCP" '^refused .*registered person' "$(mcp "$2" publicize_claims "$(publish_args "$3")")"
  e2e_check_like "$1: share over HTTP" '^403 .*registered person' "$(rest "$2" POST $SHARE "$(share_args "$3")")"
  e2e_check_like "$1: publicize over HTTP" '^403 .*registered person' "$(rest "$2" POST $PUBLISH "$(publish_args "$3")")"
  e2e_check "$1: nothing moved" "$want" "$(where "$3")"
}
gate "a person nobody registered" "$T_NEW" "$NEWS"
gate "an agent client's token naming pat" "$T_PAT_AGENT" "$GATED"
e2e_check_like "bot over stdio: share" '^refused .*registered person' "$(stdio "$BOT_KEY" share_claims_with_team "$(share_args "$BOTS")")"
e2e_check_like "bot over stdio: publicize" '^refused .*registered person' "$(stdio "$BOT_KEY" publicize_claims "$(publish_args "$BOTS")")"
e2e_check_like "bot's bearer (MCP)" '^refused .*stdio-only' "$(mcp "$T_BOT" share_claims_with_team "$(share_args "$BOTS")")"
e2e_check_like "bot's bearer (HTTP)" '^403 .*stdio-only' "$(rest "$T_BOT" POST $SHARE "$(share_args "$BOTS")")"
e2e_check_like "a run token with no live delegation (MCP)" '^refused .*delegat' "$(mcp "$T_PAT_RUN" share_claims_with_team "$(share_args "$GATED")")"
e2e_check_like "a run token with no live delegation (HTTP)" '^403 .*delegat' "$(rest "$T_PAT_RUN" POST $SHARE "$(share_args "$GATED")")"
e2e_check "nothing moved" "group pat/group pat" "$(where "$BOTS")/$(where "$GATED")"
e2e_check "no audit record was written" "$BEFORE" "$(audits)"

# ---------------------------------------------------------------------------
echo; echo "=== SHARE: pat shares a note bot wrote; sam opens it ==="
e2e_check "sam cannot open it before (HTTP)" 404 "$(status "$(rest "$T_SAM" GET "/api/v1/claims/$BOTS")")"
e2e_check_like "sam cannot open it before (MCP)" '^refused .*not found' "$(mcp "$T_SAM" get_claim "{\"claim_id\":\"$BOTS\"}")"
OUT="$(mcp "$T_PAT" share_claims_with_team "$(share_args "$BOTS")")"
e2e_check "shared over MCP" shared "$(field "$OUT" 'd["results"][0]["outcome"]')"
OUT="$(rest "$T_PAT" POST $SHARE "$(share_args "$GATED")")"
e2e_check "shared over HTTP" shared "$(field "$OUT" 'd["results"][0]["outcome"]')"
e2e_check "both are the team's" "group team/group team" "$(where "$BOTS")/$(where "$GATED")"
e2e_check "sam opens it (HTTP)" 200 "$(status "$(rest "$T_SAM" GET "/api/v1/claims/$BOTS")")"
e2e_check_like "sam opens it (MCP)" '^ok ' "$(mcp "$T_SAM" get_claim "{\"claim_id\":\"$BOTS\"}")"
e2e_check "a signed-in outsider still cannot" 404 \
  "$(status "$(rest "$(e2e_mint "$(q 'SELECT gen_random_uuid()')" "$E2E_WRITER" $S)" GET "/api/v1/claims/$BOTS")")"

# ---------------------------------------------------------------------------
echo; echo "=== HOLD: what a share refuses, and says why ==="
SEALED="$(note "$T_PAT" "a claim with sealed evidence")"
q "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ('$PAT_HOME', 0, 'active') ON CONFLICT DO NOTHING" >/dev/null
q "INSERT INTO evidence_encryption (evidence_id, group_id, epoch, encrypted_content, privacy_tier)
   SELECT id, '$PAT_HOME', 0, 'ct', 'fully_private' FROM evidence WHERE claim_id = '$SEALED' LIMIT 1" >/dev/null
e2e_check "CALIBRATION: its evidence is sealed" 1 \
  "$(q "SELECT count(*) FROM evidence_encryption x JOIN evidence e ON e.id = x.evidence_id WHERE e.claim_id = '$SEALED'")"
e2e_check_like "sealed evidence (MCP)" '^refused .*evidence' "$(mcp "$T_PAT" share_claims_with_team "$(share_args "$SEALED")")"
e2e_check_like "sealed evidence (HTTP)" '^409 .*evidence' "$(rest "$T_PAT" POST $SHARE "$(share_args "$SEALED")")"
e2e_check "it stays private" "group pat" "$(where "$SEALED")"
REJ="$(note "$T_PAT" "a rejected proposal")"
PROP="$(note "$T_PAT" "an unreviewed proposal")"
# One statement string is one transaction, so the trigger switch is private to it.
q "ALTER TABLE claims DISABLE TRIGGER USER;
   UPDATE claims SET candidate_state = 'rejected', candidate_reason = 'e2e', candidate_decided_at = now() WHERE id = '$REJ';
   UPDATE claims SET candidate_state = 'candidate' WHERE id = '$PROP';
   ALTER TABLE claims ENABLE TRIGGER USER" >/dev/null
e2e_check "CALIBRATION: one rejected, one unreviewed" "rejected/candidate" \
  "$(q "SELECT (SELECT candidate_state FROM claims WHERE id = '$REJ') || '/' || (SELECT candidate_state FROM claims WHERE id = '$PROP')")"
e2e_check_like "a rejected proposal is not shared" '^409 .*rejected' "$(rest "$T_PAT" POST $SHARE "$(share_args "$REJ")")"
e2e_check_like "an unreviewed one is not published" '^409 ' "$(rest "$T_PAT" POST $PUBLISH "$(publish_args "$PROP")")"
e2e_check "but may be shared, for review" 200 "$(status "$(rest "$T_PAT" POST $SHARE "$(share_args "$PROP")")")"
READ2="$(note "$T_PAT" "read by a second person")"
OTHER="$(new_team "team without sam")"
join "$PAT_HOME" "$SAM" reader
e2e_check_like "sam would lose it" '^refused .*lose' "$(mcp "$T_PAT" share_claims_with_team "$(share_args "$READ2" "$OTHER")")"
e2e_check "it stays private" "group pat" "$(where "$READ2")"
e2e_check_like "into a team sam reads, it moves" '^ok ' "$(mcp "$T_PAT" share_claims_with_team "$(share_args "$READ2")")"
q "UPDATE group_memberships SET revoked_at = now() WHERE group_id = '$PAT_HOME' AND agent_id = '$SAM'" >/dev/null

# ---------------------------------------------------------------------------
echo; echo "=== PUBLISH: pat publishes a team claim ==="
OUT="$(rest "$T_PAT" POST $PUBLISH "$(publish_args "$GATED")")"
e2e_check "published over HTTP" publicized "$(field "$OUT" 'd["results"][0]["outcome"]')"
e2e_check "it is public, still the team's" "public team" "$(where "$GATED")"
e2e_check "an outsider reads it" 200 \
  "$(status "$(rest "$(e2e_mint "$(q 'SELECT gen_random_uuid()')" "$E2E_WRITER" $S)" GET "/api/v1/claims/$GATED")")"

# ---------------------------------------------------------------------------
echo; echo "=== PREVIEW: a call that does not say dry_run changes nothing ==="
PRE="$(note "$T_PAT" "previewed")"
BEFORE="$(audits)"
ARGS="{\"claim_ids\":[\"$PRE\"],\"group_id\":\"$TEAM\",\"reason\":\"e2e\"}"
SHAPE='[d["dry_run"], d["changed"], d["results"], [c["claim_id"] for c in d["plan"]["claims"]], "dry_run" in d["next_step"]]'
WANT="[true, false, [], [\"$PRE\"], true]"
e2e_check "over MCP: a preview" "$WANT" "$(field "$(mcp "$T_PAT" share_claims_with_team "$ARGS")" "$SHAPE")"
e2e_check "over HTTP: a preview" "$WANT" "$(field "$(rest "$T_PAT" POST $SHARE "$ARGS")" "$SHAPE")"
e2e_check "publicize over HTTP: a preview" "$WANT" \
  "$(field "$(rest "$T_PAT" POST $PUBLISH "{\"claim_ids\":[\"$PRE\"],\"reason\":\"e2e\"}")" "$SHAPE")"
e2e_check "nothing moved, nothing audited" "group pat $BEFORE" "$(where "$PRE") $(audits)"

# ---------------------------------------------------------------------------
echo; echo "=== HISTORY: earlier versions go along, and the undo brings them back ==="
revise() {  # <claim>: supersede it over MCP; prints the new version's id
  field "$(mcp "$T_PAT" supersede_claim "{\"claim_id\":\"$1\",\"content\":\"revised $(q 'SELECT gen_random_uuid()')\",\"truth_value\":0.8,\"reason\":\"e2e\"}")" \
    'd.get("new_claim_id") or d.get("claim_id")'
}
V1="$(note "$T_PAT" "first version")"
V2="$(revise "$V1")"
e2e_check "CALIBRATION: the new version is private and points at the old" "group pat $V1" \
  "$(where "$V2") $(q "SELECT supersedes FROM claims WHERE id = '$V2'")"
OUT="$(mcp "$T_PAT" share_claims_with_team "$(share_args "$V2")")"
e2e_check "both moved; the old one named as its revision" "[[\"$V2\", null], [\"$V1\", \"$V2\"]]" \
  "$(field "$OUT" 'sorted([[r["claim_id"], r.get("revision_of")] for r in d["results"]], key=lambda r: r[1] or "")')"
opens() { for c in "$@"; do status "$(rest "$T_SAM" GET "/api/v1/claims/$c")"; printf ' '; done; }
e2e_check "sam opens both" "200 200 " "$(opens "$V1" "$V2")"
e2e_check "the audit names both" 2 \
  "$(q "SELECT count(*) FROM security_events, jsonb_array_elements_text(details->'claim_ids') x
         WHERE event_type = 'claim.shared_with_team' AND x IN ('$V1', '$V2')")"
UNDO="$(field "$OUT" 'json.dumps({"claim_ids": d["undo"]["claim_ids"], "to": d["undo"]["to"], "reason": "e2e undo"})')"
e2e_check "the undo returns both" "[\"narrowed\", \"narrowed\"]" \
  "$(field "$(rest "$T_PAT" POST /api/v1/claims/narrow "$UNDO")" '[r["outcome"] for r in d["results"]]')"
e2e_check "both are pat's again" "group pat/group pat" "$(where "$V1")/$(where "$V2")"
e2e_check "sam opens neither" "404 404 " "$(opens "$V1" "$V2")"
ONLY="{\"claim_ids\":[\"$V2\"],\"group_id\":\"$TEAM\",\"dry_run\":false,\"hull\":false,\"reason\":\"e2e\"}"
e2e_check "hull: false leaves the old one and says so" "[\"$V1\"]" \
  "$(field "$(rest "$T_PAT" POST $SHARE "$ONLY")" 'd["revisions_left_behind"]')"
e2e_check "only the new one moved" "group pat/group team" "$(where "$V1")/$(where "$V2")"
W1="$(note "$T_PAT" "a version that went to another team")"
W2="$(revise "$W1")"
q "UPDATE claims SET owner_group_id = '$OTHER' WHERE id = '$W1'" >/dev/null
e2e_check_like "a version in another team stops the share (MCP)" '^refused .*(revision|version)' \
  "$(mcp "$T_PAT" share_claims_with_team "$(share_args "$W2")")"
e2e_check_like "a version in another team stops the share (HTTP)" '^409 .*(revision|version)' \
  "$(rest "$T_PAT" POST $SHARE "$(share_args "$W2")")"
e2e_check "it stays private" "group pat" "$(where "$W2")"
q "UPDATE claims SET owner_group_id = '$E2E_WRITER_GROUP' WHERE id = '$W1'" >/dev/null
OUT="$(rest "$T_PAT" POST $SHARE "$(share_args "$W2")")"
e2e_check "a version pat cannot read: the share goes ahead" 200 "$(status "$OUT")"
e2e_check "and does not mention it" 0 "$(printf '%s' "$OUT" | grep -c "$W1")"

# ---------------------------------------------------------------------------
echo; echo "=== UNDO: pat takes back pat's own acts on a claim sam wrote ==="
undo() { printf '{"claim_ids":["%s"],"to":"%s","reason":"e2e undo"}' "$1" "$2"; }
SAMS="$(note "$T_PAT" "a claim sam wrote")"
q "ALTER TABLE claims DISABLE TRIGGER USER;
   UPDATE claims SET agent_id = '$SAM' WHERE id = '$SAMS';
   ALTER TABLE claims ENABLE TRIGGER USER" >/dev/null
e2e_check "CALIBRATION: sam's claim, in pat's space" "$SAM group pat" \
  "$(q "SELECT agent_id FROM claims WHERE id = '$SAMS'") $(where "$SAMS")"
e2e_check_like "no act of pat's yet: refused (MCP)" '^refused ' "$(mcp "$T_PAT" narrow_claims "$(undo "$SAMS" private)")"
rest "$T_PAT" POST $SHARE "$(share_args "$SAMS")" >/dev/null
rest "$T_PAT" POST $PUBLISH "$(publish_args "$SAMS")" >/dev/null
e2e_check "shared, then published" "public team" "$(where "$SAMS")"
e2e_check "sam cannot take pat's act back (HTTP)" 403 \
  "$(status "$(rest "$T_SAM" POST /api/v1/claims/narrow "$(undo "$SAMS" group)")")"
e2e_check_like "an agent client's token naming pat cannot (MCP)" '^refused .*Sign in as yourself' \
  "$(mcp "$T_PAT_AGENT" narrow_claims "$(undo "$SAMS" group)")"
e2e_check_like "nor over HTTP" '^403 .*Sign in as yourself' \
  "$(rest "$T_PAT_AGENT" POST /api/v1/claims/narrow "$(undo "$SAMS" group)")"
e2e_check "it stays public" "public team" "$(where "$SAMS")"
e2e_check_like "pat takes the publish back (MCP)" '^ok .*undo_window' \
  "$(mcp "$T_PAT" narrow_claims "$(undo "$SAMS" group)")"
e2e_check "it is the team's again" "group team" "$(where "$SAMS")"
e2e_check "pat takes the share back (HTTP)" undo_window \
  "$(field "$(rest "$T_PAT" POST /api/v1/claims/narrow "$(undo "$SAMS" private)")" 'd["results"][0]["admitted_by"]')"
e2e_check "it is in pat's space again" "group pat" "$(where "$SAMS")"
rest "$T_PAT" POST $SHARE "$(share_args "$SAMS")" >/dev/null
rest "$T_PAT" POST $PUBLISH "$(publish_args "$SAMS")" >/dev/null
q "INSERT INTO challenges (claim_id, challenger_id, challenge_type, explanation)
   VALUES ('$SAMS', '$E2E_WRITER', 'factual_error', 'an outsider disagrees')" >/dev/null
e2e_check_like "built on since: refused (HTTP)" '^403 .*SHR13' \
  "$(rest "$T_PAT" POST /api/v1/claims/narrow "$(undo "$SAMS" group)")"
e2e_check "it stays public" "public team" "$(where "$SAMS")"

# ---------------------------------------------------------------------------
echo; echo "=== TWICE: two shares of one claim at once ==="
RACE="$(note "$T_PAT" "shared twice at once")"
BEFORE="$(audits)"
rest "$T_PAT" POST $SHARE "$(share_args "$RACE")" > "$WORK/r1" &
P1=$!
rest "$T_PAT" POST $SHARE "$(share_args "$RACE")" > "$WORK/r2" &
P2=$!
wait "$P1" "$P2"
e2e_check "one moved it, the other was refused" "200 409" \
  "$(printf '%s\n%s\n' "$(status "$(cat "$WORK/r1")")" "$(status "$(cat "$WORK/r2")")" | sort | xargs)"
e2e_check "one audit record" 1 "$(($(audits) - BEFORE))"

e2e_finish

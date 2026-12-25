# shellcheck shell=bash
# Shared by the e2e probes: the AUTHENTICATED listener their write arms run on.
#
# Since backlog 1646c653 the --allow-unauthenticated-http listener is READ-ONLY
# and PUBLIC-ONLY (its injected principal is a reader agent with no group), so
# every write a probe sends through it is refused at the scope gate before the
# tool body runs. A probe that measures a write therefore runs it on a
# --jwt-secret listener, as a bearer for a caller agent of its own: the shape
# probe-httpid.sh's `oauth` arm and probe-batch-h.sh's `caller_auth` arm
# measure. The unauthenticated listener stays for the arms that measure THAT
# surface (probe-batch-h.sh `unauth_listener`, probe-httpid.sh `unauth`).
#
# Source this AFTER defining `q` (the superuser psql helper every probe has),
# then call `e2e_auth_init <label>` once. It sets:
#   E2E_JWT_SECRET     a random per-run HS256 secret. It lives in this shell's
#                      memory and the server's environment only: never on disk,
#                      never on an argv.
#   E2E_WRITER         a fresh agent with its own personal group (105's
#                      definer), the caller every write arm acts as; agents
#                      survive TRUNCATE, so each run makes a new one.
#   E2E_WRITER_GROUP   that personal group.
#   E2E_WRITER_BEARER  a claims:read,claims:write,edges:write,evidence:write
#                      bearer for E2E_WRITER.
#   E2E_AUTH           curl arguments carrying that bearer (an array).
# and provides:
#   e2e_mint <sub> <agent> <scopes> [client_type]   a bearer under the secret,
#                      in the claim shape /oauth/token issues
#   e2e_new_agent <name>   a fresh agent with its personal group; prints its id
#   e2e_writer_exec <command...>   exec the command as the WRITE listener:
#                      EPIGRAPH_JWT_SECRET in its environment, no unauthenticated
#                      flag. Run it in the background of the probe's own launch
#                      line, e.g.
#                        DATABASE_URL="$E2E_APP_DSN" e2e_writer_exec "$BIN" \
#                          --agent-key "$E2E_AGENT_KEY" --listen "unix:$SOCK" > "$LOG" 2>&1 &
#
# A/B against an OLD binary: with E2E_UNAUTH_WRITES set (README), the probes
# keep the shape that binary was measured with: the writer listener is the
# unauthenticated one with that flag, and no bearer is sent. E2E_WRITER is
# then empty, and each probe reads its author off a write, as before.

e2e_new_agent() {
  local id
  id=$(q "INSERT INTO agents (public_key, display_name) VALUES (decode(md5(random()::text)||md5(random()::text),'hex'), 'e2e $1') RETURNING id" | head -1)
  q "SELECT public.epigraph_ensure_personal_group('$id')" >/dev/null
  printf '%s' "$id"
}

e2e_mint() {  # <sub> <agent> <scopes, comma-separated> [client_type, default human]
  SECRET="$E2E_JWT_SECRET" python3 - "$1" "$2" "$3" "${4:-human}" <<'PY'
import base64, hashlib, hmac, json, os, sys, time, uuid
sub, agent, scopes, ctype = sys.argv[1], sys.argv[2], sys.argv[3].split(","), sys.argv[4]
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
now = int(time.time()) - 2
claims = {"sub": sub, "iss": "epigraph", "aud": "epigraph-api", "exp": now + 3600,
          "iat": now, "nbf": now, "jti": str(uuid.uuid4()), "scopes": scopes,
          "client_type": ctype, "owner_id": sub, "agent_id": agent}
head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
body = b64(json.dumps(claims).encode())
sig = hmac.new(os.environ["SECRET"].encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
print(f"{head}.{body}.{b64(sig)}")
PY
}

e2e_auth_init() {  # <label>
  E2E_AUTH=()
  E2E_WRITER=""
  E2E_WRITER_GROUP=""
  E2E_WRITER_BEARER=""
  if [ -n "${E2E_UNAUTH_WRITES-}" ]; then
    E2E_JWT_SECRET=""
    echo "### listener: unauthenticated with E2E_UNAUTH_WRITES (an old binary's shape; no bearer)"
    return 0
  fi
  command -v python3 >/dev/null || { echo "FAIL: the write listener needs python3 to mint bearers" >&2; exit 2; }
  E2E_JWT_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  E2E_WRITER=$(e2e_new_agent "writer $1")
  E2E_WRITER_GROUP=$(q "SELECT id FROM groups WHERE did_key = 'did:epigraph:personal:$E2E_WRITER'")
  [ -n "$E2E_WRITER" ] && [ -n "$E2E_WRITER_GROUP" ] \
    || { echo "FAIL: could not seed the writer agent and its personal group" >&2; exit 1; }
  E2E_WRITER_BEARER="$(e2e_mint "$(q "SELECT gen_random_uuid()")" "$E2E_WRITER" claims:read,claims:write,edges:write,evidence:write)"
  E2E_AUTH=(-H "Authorization: Bearer $E2E_WRITER_BEARER")
  echo "### listener: --jwt-secret (per-run secret); writer agent=$E2E_WRITER group=$E2E_WRITER_GROUP"
}

e2e_writer_exec() {  # <command...>
  if [ -n "${E2E_JWT_SECRET-}" ]; then
    export EPIGRAPH_JWT_SECRET="$E2E_JWT_SECRET"
    exec "$@"
  fi
  unset EPIGRAPH_JWT_SECRET
  # shellcheck disable=SC2086  # E2E_UNAUTH_WRITES is a flag list, split on purpose
  exec "$@" --allow-unauthenticated-http ${E2E_UNAUTH_WRITES-}
}

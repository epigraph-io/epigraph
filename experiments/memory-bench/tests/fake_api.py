"""A stand-in for the EpiGraph HTTP API, for the memory-bench adapter's tests.

It serves only the routes the adapter calls, and it enforces their scopes the
way the real handlers do: `POST /api/v1/claims` needs `claims:write`,
`POST /api/v1/groups` needs `groups:write`, and the reads need `claims:read`.
A token's scopes are the requested scopes that the client was granted (the
client_credentials grant's intersection). Every request is logged with the
token's scopes, so a test can show which token each phase used.

Its semantic search ignores the query and returns the newest claims first,
so a recall that keeps another scenario's memories shows up in a test: the
isolation must come from the adapter's scenario filter, not from ranking.
"""
import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

CLIENT_ID = "bench-client"
CLIENT_SECRET = "bench-secret-not-real"


class FakeApi:
    def __init__(self, granted=("claims:read", "claims:write", "groups:write"),
                 ignore_requested_scope=False, misreport_scope=False):
        self.granted = set(granted)
        # ignore_requested_scope: every token gets every granted scope.
        # misreport_scope: ... and the token response still names only the
        # requested scopes, so only a refused write can show the difference.
        self.ignore_requested_scope = ignore_requested_scope or misreport_scope
        self.misreport_scope = misreport_scope
        self.write_on_search = False
        # count_hides_group_claims: GET /api/v1/claims `total` leaves out
        # group claims, so a before/after count cannot see the bench's writes.
        self.count_hides_group_claims = False
        self.tokens = {}
        self.claims = []
        self.groups = {}
        self.log = []
        self.agent_id = str(uuid.uuid4())
        self.lock = threading.Lock()
        api = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _json(self, code, body):
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                return json.loads(self.rfile.read(n) or b"{}")

            def _scopes(self):
                auth = self.headers.get("Authorization", "")
                token = auth[len("Bearer "):] if auth.startswith("Bearer ") else None
                return token, api.tokens.get(token)

            def _record(self, token, scopes):
                with api.lock:
                    api.log.append({"method": self.command, "path": urlparse(self.path).path,
                                    "token": token, "scopes": sorted(scopes or [])})

            def do_POST(self):
                path = urlparse(self.path).path
                body = self._body()
                if path == "/oauth/token":
                    self._record(None, None)
                    if (body.get("client_id"), body.get("client_secret")) != (CLIENT_ID,
                                                                              CLIENT_SECRET):
                        return self._json(401, {"error": "invalid_client"})
                    requested = set((body.get("scope") or "").split()) or api.granted
                    scopes = (api.granted if api.ignore_requested_scope
                              else requested & api.granted)
                    token = "tok-" + uuid.uuid4().hex
                    api.tokens[token] = scopes
                    return self._json(200, {"access_token": token, "token_type": "Bearer",
                                            "expires_in": 3600,
                                            "scope": " ".join(sorted(
                                                requested if api.misreport_scope else scopes))})
                token, scopes = self._scopes()
                self._record(token, scopes)
                if scopes is None:
                    return self._json(401, {"error": "unauthorized"})
                if path == "/api/v1/groups":
                    if "groups:write" not in scopes:
                        return self._json(403, {"error": "forbidden"})
                    gid = str(uuid.uuid4())
                    api.groups[gid] = body
                    return self._json(201, {"group_id": gid, "did_key": "did:key:zfake",
                                            "epoch": 0})
                if path == "/api/v1/claims":
                    if "claims:write" not in scopes:
                        return self._json(403, {"error": "forbidden"})
                    if body.get("agent_id") != api.agent_id:
                        return self._json(400, {"error": "agent_id"})
                    if body.get("group_id") not in api.groups:
                        return self._json(403, {"error": "group"})
                    with api.lock:
                        for c in api.claims:
                            if c["content"] == body["content"] and body.get("if_not_exists"):
                                return self._json(200, dict(c, was_created=False))
                        claim = {"id": str(uuid.uuid4()), "content": body["content"],
                                 "group_id": body["group_id"], "labels": body.get("labels", [])}
                        api.claims.append(claim)
                    return self._json(201, dict(claim, was_created=True))
                if path == "/api/v1/search/semantic":
                    if "claims:read" not in scopes:
                        return self._json(403, {"error": "forbidden"})
                    if api.write_on_search:
                        with api.lock:
                            api.claims.append({"id": str(uuid.uuid4()), "content": "intruder",
                                               "group_id": None, "labels": []})
                    ranked = list(reversed(api.claims))[: int(body.get("limit") or 10)]
                    results = [{"claim_id": c["id"], "statement": c["content"],
                                "similarity": 0.5} for c in ranked]
                    return self._json(200, {"results": results, "total": len(results),
                                            "query_time_ms": 1})
                return self._json(404, {"error": "not found"})

            def do_GET(self):
                parsed = urlparse(self.path)
                token, scopes = self._scopes()
                self._record(token, scopes)
                if scopes is None:
                    return self._json(401, {"error": "unauthorized"})
                if "claims:read" not in scopes:
                    return self._json(403, {"error": "forbidden"})
                if parsed.path == "/api/v1/agents/me":
                    return self._json(200, {"agent_id": api.agent_id, "display_name": "bench"})
                if parsed.path == "/api/v1/claims":
                    limit = int(parse_qs(parsed.query).get("limit", ["20"])[0])
                    visible = [c for c in api.claims
                                if not (api.count_hides_group_claims and c["group_id"])]
                    return self._json(200, {"claims": visible[:limit],
                                            "total": len(visible), "limit": limit,
                                            "offset": 0})
                return self._json(404, {"error": "not found"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    def write_bench_env(self, path, base_url=None):
        with open(path, "w") as f:
            f.write(f"MEMBENCH_STATE_DIR={path}\n"
                    f"EPIGRAPH_BENCH_BASE_URL={base_url or self.base_url}\n"
                    "EPIGRAPH_BENCH_TOKEN=unused\n"
                    f"EPIGRAPH_BENCH_CLIENT_ID={CLIENT_ID}\n"
                    f"EPIGRAPH_BENCH_CLIENT_SECRET={CLIENT_SECRET}\n")

//! Integration tests for the MCP federation gateway's client + registry
//! (`epigraph_mcp::federation`), exercised against a **stub** downstream
//! streamable-HTTP MCP server stood up on `127.0.0.1:0`.
//!
//! No database is touched: the gateway's federation layer is a pure MCP client
//! over rmcp's streamable-HTTP transport, so it can be tested end-to-end against
//! a tiny hand-rolled `ServerHandler` — we never construct an
//! `EpiGraphMcpFull` (which needs a pool).
//!
//! What is asserted:
//! - `list_federated_tools()` surfaces the stub's tool (with optional prefix);
//! - `invoke()` proxies a `tools/call` and returns the stub's result;
//! - the stub receives a token EXCHANGED for the caller's at the kernel's
//!   token endpoint (aud = the extension, same principal), never the caller's
//!   own bearer (backlog c9b82fae), captured by a test-side middleware that
//!   mirrors production's `bearer_auth_middleware`; and a registry with no
//!   exchange, or an exchange the kernel refuses, forwards nothing;
//! - two extensions exporting the SAME effective tool name make `build()` fail
//!   with a collision, while a distinct `prefix=` on one is the escape hatch;
//! - an unreachable address degrades gracefully (empty tools, healthy=false, no
//!   panic) instead of taking the gateway down;
//! - a `reconnect_tick` REVIVES an extension that was down at build time — the
//!   boot race that left episcience unroutable in production for hours — and is
//!   a no-op against one that is still down or already healthy.

#[path = "support/federation_stub.rs"]
mod stub;

#[path = "support/token_exchange_endpoint.rs"]
mod tx;

use std::sync::{Arc, Mutex};

use axum::Router;
use epigraph_mcp::federation::config::ExtensionConfig;
use epigraph_mcp::federation::{FederationRegistry, SharedFederation};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListToolsResult,
    ServerCapabilities, ServerConfig, Tool,
};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::tower::{
    StreamableHttpServerConfig, StreamableHttpService,
};
use rmcp::{ErrorData, RoleServer, ServerHandler};

/// Shared slot the capture middleware writes the last-seen request HEADERS
/// into. Cloned into both the middleware and the assertion.
///
/// **Widened by PR-10** from a single `Option<String>` holding `Authorization`.
/// The federation clause PR-10 was handed — "`epigraph-mcp/src/federation/`
/// forwards the `Viewer` group set as a header" — was REJECTED (see
/// `no_group_or_identity_header_is_forwarded_to_the_downstream`), and the
/// property that replaces it is a statement about what the gateway does NOT
/// send. A capture that only ever looked at one header could not make it.
///
/// Widened again (backlog c9b82fae) to EVERY request's headers, in order: a
/// downstream sees the discovery session's requests and each call's
/// (`initialize`, the call, the session delete), and "the last one" can be
/// either, so a test that asks what a call carried must see them all.
type AuthSlot = Arc<Mutex<Vec<axum::http::HeaderMap>>>;

/// A minimal downstream MCP server exposing exactly one tool named `tool_name`.
/// `call_tool` echoes a fixed payload so the gateway-side test can assert the
/// proxied result round-tripped. `get_info` advertises the tools capability,
/// without which `initialize` / `list_tools` would not behave.
#[derive(Clone)]
struct StubServer {
    tool_name: String,
}

impl ServerHandler for StubServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }

    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let schema = serde_json::json!({ "type": "object", "properties": {} });
        let obj = schema.as_object().cloned().unwrap_or_default();
        Ok(ListToolsResult::with_all_items(vec![Tool::new(
            self.tool_name.clone(),
            "stub downstream tool",
            Arc::new(obj),
        )]))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: rmcp::service::RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        // A reply of a chosen size, for the response-cap test.
        if let Some(len) = reply_len_for(&request.name) {
            return Ok(CallToolResult::success(vec![ContentBlock::text("r".repeat(len))]).into());
        }
        // Echo the tool name so the gateway test can confirm the DOWNSTREAM
        // (un-prefixed) name arrived, proving prefix stripping on the proxy path.
        Ok(CallToolResult::success(vec![ContentBlock::text(format!(
            "stub handled `{}`",
            request.name
        ))])
        .into())
    }
}

/// The stub's sized replies: a tool named `oversized_reply` answers with 17 MiB
/// of text, `large_reply` with 15 MiB, either side of the gateway's 16 MiB
/// response cap. Any other tool echoes its name.
fn reply_len_for(tool: &str) -> Option<usize> {
    match tool {
        "oversized_reply" => Some(17 * 1024 * 1024),
        "large_reply" => Some(15 * 1024 * 1024),
        _ => None,
    }
}

/// Capture middleware: records the incoming `Authorization` header into `slot`,
/// then forwards. This is the test-side analogue of production's
/// `bearer_auth_middleware` — it asserts the token arrived *over HTTP*, without
/// coupling to rmcp's internal request-context plumbing.
async fn capture_auth(
    slot: AuthSlot,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    slot.lock().unwrap().push(req.headers().clone());
    next.run(req).await
}

/// Stand up a stub MCP server exposing one tool, on an ephemeral loopback port.
/// Returns the bound `host:port` (as the registry's `addr` form) and the auth
/// slot the capture middleware writes into.
async fn spawn_stub(tool_name: &str) -> (String, AuthSlot) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    (addr, serve_stub(listener, tool_name))
}

/// As [`spawn_stub`], but binds a caller-chosen `host:port`. Used by the
/// reconnect test to bring an extension up on the exact address the gateway
/// already failed to reach.
async fn spawn_stub_on(addr: &str, tool_name: &str) -> AuthSlot {
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    serve_stub(listener, tool_name)
}

/// Serve the stub + capture middleware on an already-bound listener. Binding is
/// the caller's job so a test can reserve a port, release it, and later reclaim
/// exactly that port.
fn serve_stub(listener: tokio::net::TcpListener, tool_name: &str) -> AuthSlot {
    let slot: AuthSlot = Arc::new(Mutex::new(Vec::new()));
    let tool_name = tool_name.to_string();

    let service = StreamableHttpService::new(
        move || {
            Ok(StubServer {
                tool_name: tool_name.clone(),
            })
        },
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default(),
    );

    let slot_for_mw = slot.clone();
    let router: Router =
        Router::new()
            .nest_service("/mcp", service)
            .layer(axum::middleware::from_fn(move |req, next| {
                let slot = slot_for_mw.clone();
                capture_auth(slot, req, next)
            }));

    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    slot
}

/// Every extension name a test in this file mounts: the audiences the test
/// token endpoint may mint for.
const AUDIENCES: &[&str] = &[
    "episcience",
    "big",
    "clashing",
    "ext_a",
    "ext_b",
    "ghost",
    "late",
];

/// A gateway client of a fresh test token endpoint for [`AUDIENCES`].
async fn exchange() -> epigraph_mcp::federation::client::TokenExchange {
    tx::spawn_token_endpoint(tx::SECRET, AUDIENCES)
        .await
        .exchange()
}

/// A kernel access token for a fresh caller.
fn caller() -> String {
    tx::kernel_token(tx::SECRET, &["claims:read"])
}

/// Every `Authorization` header the stub saw that is NOT the discovery
/// session's: what the gateway's per-call sessions carried.
fn call_bearers(slot: &AuthSlot) -> Vec<String> {
    slot.lock()
        .unwrap()
        .iter()
        .filter_map(|h| h.get(axum::http::header::AUTHORIZATION))
        .filter_map(|v| v.to_str().ok().map(str::to_string))
        .filter(|b| b != "Bearer discovery-tok")
        .collect()
}

fn cfg(name: &str, addr: &str, prefix: Option<&str>) -> ExtensionConfig {
    ExtensionConfig {
        name: name.to_string(),
        addr: addr.to_string(),
        scope: format!("{name}:tools"),
        prefix: prefix.map(str::to_string),
    }
}

#[tokio::test]
async fn lists_and_invokes_stub_tool() {
    let (addr, _slot) = spawn_stub("ping").await;
    let registry = FederationRegistry::build(vec![cfg("episcience", &addr, None)], "discovery-tok")
        .await
        .expect("build should succeed against a reachable stub")
        .with_token_exchange(exchange().await);

    // list_federated_tools surfaces the stub's single tool.
    let tools = registry.list_federated_tools();
    assert_eq!(tools.len(), 1, "expected exactly the stub's one tool");
    assert_eq!(tools[0].name.as_ref(), "ping");

    // route + required_scope resolve to the owning extension.
    assert!(registry.route("ping").is_some());
    assert_eq!(registry.required_scope("ping"), Some("episcience:tools"));
    assert!(registry.route("nonexistent").is_none());

    // invoke() proxies the call and returns the stub's result.
    let result = registry
        .invoke("ping", &caller(), None)
        .await
        .expect("invoke should proxy to the stub");
    let text = result.content[0]
        .as_text()
        .expect("stub returns text content")
        .text
        .clone();
    assert_eq!(
        text, "stub handled `ping`",
        "downstream should receive the un-prefixed tool name"
    );
}

/// **Backlog c9b82fae: no token passthrough.** The downstream receives a token
/// EXCHANGED for the caller's, never the caller's own bearer: the caller's
/// token (the sentinel) appears nowhere in the request the stub saw, it went
/// to the kernel's token endpoint instead, and what the stub got names the
/// same principal with the extension's audience, which the kernel's own
/// validator refuses (so the extension cannot replay it at the kernel).
///
/// Fails on the pre-fix gateway: `invoke_once` forwarded `caller_token`
/// verbatim, so the stub saw `Bearer <sentinel>`.
#[tokio::test]
async fn the_downstream_receives_an_exchanged_token_never_the_callers_bearer() {
    let (addr, slot) = spawn_stub("ping").await;
    let endpoint = tx::spawn_token_endpoint(tx::SECRET, AUDIENCES).await;
    let registry = FederationRegistry::build(vec![cfg("episcience", &addr, None)], "discovery-tok")
        .await
        .expect("build should succeed against a reachable stub")
        .with_token_exchange(endpoint.exchange());
    let sentinel = tx::kernel_token(tx::SECRET, &["claims:read", "episcience:tools"]);

    registry
        .invoke("ping", &sentinel, None)
        .await
        .expect("invoke should proxy to the stub");

    let requests = slot.lock().unwrap().clone();
    for headers in &requests {
        for (name, value) in headers {
            assert!(
                !value
                    .as_bytes()
                    .windows(sentinel.len())
                    .any(|w| w == sentinel.as_bytes()),
                "the caller's own bearer reached the downstream in `{name}`: token passthrough"
            );
        }
    }
    let bearers = call_bearers(&slot);
    assert!(!bearers.is_empty(), "the call's session carried a bearer");
    assert!(
        bearers.iter().all(|b| *b == bearers[0]),
        "one exchanged token per call: {bearers:?}"
    );
    let forwarded = bearers[0]
        .strip_prefix("Bearer ")
        .expect("a bearer")
        .to_string();
    assert_eq!(
        *endpoint.subjects.lock().unwrap(),
        vec![sentinel.clone()],
        "the caller's bearer went to the kernel's token endpoint, once"
    );

    let jwt = epigraph_auth::JwtConfig::from_secret(tx::SECRET);
    let caller = jwt.validate_token(&sentinel).unwrap();
    let got = jwt
        .validate_token_for_audience(&forwarded, "episcience")
        .expect("the forwarded token is for the extension");
    assert_eq!(
        (got.sub, got.agent_id, got.owner_id),
        (caller.sub, caller.agent_id, caller.owner_id),
        "the forwarded token names the caller"
    );
    assert!(got.exp <= caller.exp && got.exp - got.iat <= epigraph_auth::EXCHANGED_TOKEN_MAX_SECS);
    assert!(
        jwt.validate_token(&forwarded).is_err(),
        "the forwarded token must not be admitted on a kernel route"
    );
}

/// A registry with no token exchange REFUSES a federated call: it never falls
/// back to forwarding the caller's own bearer, and never dials the downstream
/// with it (the stub's last request is still the discovery session's).
#[tokio::test]
async fn a_registry_without_a_token_exchange_forwards_nothing() {
    let (addr, slot) = spawn_stub("ping").await;
    let registry = FederationRegistry::build(vec![cfg("episcience", &addr, None)], "discovery-tok")
        .await
        .expect("build should succeed against a reachable stub");
    let sentinel = caller();

    let err = registry
        .invoke("ping", &sentinel, None)
        .await
        .expect_err("no exchange configured: the call must be refused");
    assert!(
        matches!(
            err,
            epigraph_mcp::federation::client::FederationError::Exchange(_)
        ),
        "{err:?}"
    );
    assert!(
        call_bearers(&slot).is_empty(),
        "the downstream saw nothing but discovery: {:?}",
        call_bearers(&slot)
    );
}

/// An exchange the kernel REFUSES (here: the extension is not one of its
/// configured audiences) is a refused call: the downstream is not dialled
/// and the caller's bearer goes nowhere but the token endpoint.
#[tokio::test]
async fn a_refused_exchange_forwards_nothing() {
    let (addr, slot) = spawn_stub("ping").await;
    let endpoint = tx::spawn_token_endpoint(tx::SECRET, &["some-other-extension"]).await;
    let registry = FederationRegistry::build(vec![cfg("episcience", &addr, None)], "discovery-tok")
        .await
        .expect("build should succeed against a reachable stub")
        .with_token_exchange(endpoint.exchange());

    let err = registry
        .invoke("ping", &caller(), None)
        .await
        .expect_err("an unknown audience must be refused");
    let msg = err.to_string();
    assert!(msg.contains("invalid_target"), "{msg}");
    assert!(call_bearers(&slot).is_empty(), "{:?}", call_bearers(&slot));
}

/// **PR-10's federation clause, rejected with evidence.**
///
/// The plan's *Files* line asks that `epigraph-mcp/src/federation/` "forward
/// the `Viewer` group set as a header". That was not implemented, and this test
/// is the record of why — an unimplemented clause with a reason and a guard is
/// worth more than a clause implemented because it was written down.
///
/// 1. **It is redundant.** `client::invoke_once` already forwards the CALLER'S
///    OWN bearer verbatim (`connect(addr, Some(caller_token))` →
///    `.bearer_auth(token)`; since backlog c9b82fae a token EXCHANGED for it,
///    naming the same principal), and `server.rs::call_tool` refuses a federated
///    call outright when there is no raw caller token to forward ("federated
///    tools are unavailable over stdio"). The downstream therefore validates
///    the real principal and derives its own `Viewer` from its own
///    `group_memberships`. That is the model
///    `docs/superpowers/specs/2026-07-23-mcp-federation-gateway-design.md`
///    states: "single credential, single token across both hops".
///
/// 2. **It is a regression risk.** A gateway-asserted group set is an
///    *assertion the downstream must trust*. The moment anything downstream
///    reads it for authorization, read authority is being materialised from a
///    request header — which is exactly the shape
///    `epigraph-db/tests/no_anonymous_viewer.rs` exists to prevent, and a
///    strictly weaker control than a token the downstream can validate.
///    `ExtensionConfig` has no field in which such a contract could even be
///    declared (`name` / `addr` / `scope` / `prefix`).
///
/// So the invariant asserted here is the inverse of the plan's clause: the
/// gateway sends the caller's credential and **no identity or group assertion
/// of its own**. If someone later adds one, this test is what tells them it was
/// a decision and not an oversight.
#[tokio::test]
async fn no_group_or_identity_header_is_forwarded_to_the_downstream() {
    let (addr, slot) = spawn_stub("ping").await;
    let registry = FederationRegistry::build(vec![cfg("episcience", &addr, None)], "discovery-tok")
        .await
        .expect("build should succeed against a reachable stub")
        .with_token_exchange(exchange().await);

    let sentinel = caller();
    registry
        .invoke("ping", &sentinel, None)
        .await
        .expect("invoke should proxy to the stub");

    let requests = slot.lock().unwrap().clone();
    assert!(!requests.is_empty(), "stub saw request headers");

    // Nothing that names a principal, a group, or a tenancy decision.
    for seen in &requests {
        for banned in [
            "x-epigraph-groups",
            "x-epigraph-group-ids",
            "x-epigraph-viewer",
            "x-epigraph-agent-id",
            "x-epigraph-principal",
            "x-epigraph-owner-group-id",
            "x-epigraph-visibility",
            "x-forwarded-user",
        ] {
            assert!(
                seen.get(banned).is_none(),
                "the gateway forwarded `{banned}`. A downstream that trusts a \
             gateway-asserted identity or group set derives read authority from \
             an untrusted header; forward a token for the caller instead, which \
             the downstream can validate."
            );
        }
    }

    // …and the positive control: a credential for the caller DID arrive (its
    // exchanged token, never its own bearer), so the absence above is "we
    // send only the token", not "we sent nothing".
    let bearers = call_bearers(&slot);
    assert!(
        !bearers.is_empty(),
        "a bearer for the call reached the downstream"
    );
    assert!(
        bearers.iter().all(|b| *b != format!("Bearer {sentinel}")),
        "never the caller's own"
    );
}

#[tokio::test]
async fn prefix_is_applied_to_effective_name_and_stripped_on_invoke() {
    let (addr, _slot) = spawn_stub("ping").await;
    let registry = FederationRegistry::build(
        vec![cfg("episcience", &addr, Some("episcience__"))],
        "discovery-tok",
    )
    .await
    .unwrap()
    .with_token_exchange(exchange().await);

    // Advertised (effective) name carries the prefix.
    let tools = registry.list_federated_tools();
    assert_eq!(tools[0].name.as_ref(), "episcience__ping");
    assert!(registry.route("episcience__ping").is_some());
    // The bare downstream name is NOT a gateway route.
    assert!(registry.route("ping").is_none());

    // Invoking the prefixed name strips the prefix before forwarding, so the
    // stub sees the bare `ping`.
    let result = registry
        .invoke("episcience__ping", &caller(), None)
        .await
        .unwrap();
    let text = result.content[0].as_text().unwrap().text.clone();
    assert_eq!(text, "stub handled `ping`");
}

#[tokio::test]
async fn colliding_tool_names_across_extensions_fail_build() {
    // Two DISTINCT stubs (distinct ports) both exporting `dup`, neither
    // prefixed -> same effective name -> build() must error.
    let (addr_a, _a) = spawn_stub("dup").await;
    let (addr_b, _b) = spawn_stub("dup").await;

    // `FederationRegistry` is not `Debug` (it holds live rmcp sessions), so
    // match rather than `expect_err`.
    let result = FederationRegistry::build(
        vec![cfg("ext_a", &addr_a, None), cfg("ext_b", &addr_b, None)],
        "discovery-tok",
    )
    .await;
    let err = match result {
        Ok(_) => panic!("colliding effective tool names must fail build"),
        Err(e) => e,
    };

    let msg = err.to_string();
    assert!(
        msg.contains("dup"),
        "collision error should name the tool: {msg}"
    );
    assert!(
        msg.contains("ext_a") && msg.contains("ext_b"),
        "collision error should name both extensions: {msg}"
    );
}

#[tokio::test]
async fn prefix_resolves_collision_between_extensions() {
    // Same two stubs both exporting `dup`, but one prefixed -> distinct
    // effective names -> build() succeeds and both are routable.
    let (addr_a, _a) = spawn_stub("dup").await;
    let (addr_b, _b) = spawn_stub("dup").await;

    let registry = FederationRegistry::build(
        vec![
            cfg("ext_a", &addr_a, None),
            cfg("ext_b", &addr_b, Some("b__")),
        ],
        "discovery-tok",
    )
    .await
    .expect("distinct prefixes must resolve the collision")
    .with_token_exchange(exchange().await);

    assert!(registry.route("dup").is_some());
    assert!(registry.route("b__dup").is_some());
    assert_eq!(registry.list_federated_tools().len(), 2);
}

#[tokio::test]
async fn unreachable_extension_degrades_gracefully() {
    // Bind :0 to reserve a port, then DROP the listener so the port is closed:
    // guaranteed connection-refused, deterministic, fast.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let dead_addr = format!("127.0.0.1:{port}");

    let registry = FederationRegistry::build(vec![cfg("ghost", &dead_addr, None)], "discovery-tok")
        .await
        .expect("an unreachable extension must NOT fail the whole build")
        .with_token_exchange(exchange().await);

    // No tools routed; the gateway stands, just without this extension.
    assert!(
        registry.list_federated_tools().is_empty(),
        "unreachable extension contributes no tools"
    );
    assert!(registry.route("anything").is_none());
    assert!(
        !registry.is_empty(),
        "the extension is still mounted (unhealthy)"
    );
}

#[tokio::test]
async fn reconnect_tick_revives_an_extension_that_was_down_at_boot() {
    // Reproduce production's boot race deterministically: reserve a port, drop
    // the listener so the gateway's build-time dial is refused, then bring the
    // extension up on that exact port afterwards.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let addr = format!("127.0.0.1:{port}");

    let federation = SharedFederation::new(
        FederationRegistry::build(vec![cfg("episcience", &addr, None)], "discovery-tok")
            .await
            .expect("an unreachable extension must not fail the build")
            .with_token_exchange(exchange().await),
    );

    // Baseline: mounted, but contributing nothing.
    assert!(!federation.is_empty(), "the extension is mounted");
    assert!(
        federation.list_federated_tools().is_empty(),
        "an unhealthy mount routes no tools"
    );
    assert!(federation.route_config("ping").is_none());

    // A tick while the extension is STILL down must be a quiet no-op — not a
    // panic, and not a spurious promotion.
    federation.reconnect_tick().await;
    assert!(
        federation.list_federated_tools().is_empty(),
        "ticking against a dead extension must not promote it"
    );

    // The extension finally comes up, on the same address.
    let slot = spawn_stub_on(&addr, "ping").await;
    federation.reconnect_tick().await;

    // It is now advertised...
    let tools = federation.list_federated_tools();
    assert_eq!(tools.len(), 1, "reconnect should route the stub's one tool");
    assert_eq!(tools[0].name.as_ref(), "ping");
    assert_eq!(
        federation.route_config("ping").map(|c| c.scope),
        Some("episcience:tools".to_string()),
        "the revived route must carry the extension's configured scope gate"
    );

    // ...and actually callable end-to-end, with the caller's exchanged token.
    // Listing alone would pass even if the routing map were updated but the
    // session were not, so assert the round-trip.
    let result = federation
        .invoke("ping", &caller(), None)
        .await
        .expect("a revived extension must be invocable");
    assert_eq!(
        result.content[0].as_text().unwrap().text,
        "stub handled `ping`"
    );
    assert!(
        !call_bearers(&slot).is_empty(),
        "a call's exchanged token, not only discovery, must reach the revived downstream"
    );
}

#[tokio::test]
async fn reconnect_tick_leaves_healthy_extensions_untouched() {
    let (addr, _slot) = spawn_stub("ping").await;
    let federation = SharedFederation::new(
        FederationRegistry::build(vec![cfg("episcience", &addr, None)], "discovery-tok")
            .await
            .unwrap()
            .with_token_exchange(exchange().await),
    );
    assert_eq!(federation.list_federated_tools().len(), 1);

    // Ticking a fully-healthy registry must not duplicate routes or drop them.
    federation.reconnect_tick().await;

    let tools = federation.list_federated_tools();
    assert_eq!(
        tools.len(),
        1,
        "a healthy extension must not be re-mounted or duplicated by a tick"
    );
    assert_eq!(tools[0].name.as_ref(), "ping");
    assert!(federation.route_config("ping").is_some());
}

#[tokio::test]
async fn absent_extensions_yield_empty_registry() {
    let registry = FederationRegistry::build(vec![], "discovery-tok")
        .await
        .unwrap()
        .with_token_exchange(exchange().await);
    assert!(registry.is_empty());
    assert!(registry.list_federated_tools().is_empty());
}

// ── Health of a MOUNTED extension, and honest call failures ────────────────
//
// Backlog c19cdae0: once an extension had mounted, the gateway never looked at
// it again. `reconnect_tick` re-dialled only unhealthy extensions, and nothing
// ever set `healthy` back to false, so the boot-time tool list was advertised
// for the life of the process whatever the extension did afterwards.
//
// Backlog 7ea4bd74: every failure of a proxied call (the extension's own
// JSON-RPC error, a refused connection, a call that never answers) reached the
// caller as the same redacted "internal error", and the proxied call itself
// had no timeout.

/// What a [`DynStub`] does, changed by the test while it is being served.
#[derive(Clone)]
struct StubControl {
    /// The tools `tools/list` advertises right now.
    tools: Arc<Mutex<Vec<String>>>,
    /// While set, every HTTP request is answered 503: the extension is "down"
    /// for a new handshake AND for a request on its existing session.
    down: Arc<std::sync::atomic::AtomicBool>,
}

impl StubControl {
    fn set_tools(&self, names: &[&str]) {
        *self.tools.lock().unwrap() = names.iter().map(|n| (*n).to_string()).collect();
    }

    fn set_down(&self, down: bool) {
        self.down.store(down, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A downstream whose tool list is read from [`StubControl`] on every
/// `tools/list`. `refuses` answers a JSON-RPC invalid-params error; `hangs`
/// never answers; any other tool echoes its name.
#[derive(Clone)]
struct DynStub {
    control: StubControl,
}

impl ServerHandler for DynStub {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }

    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let schema = serde_json::json!({ "type": "object", "properties": {} });
        let obj = Arc::new(schema.as_object().cloned().unwrap_or_default());
        let tools = self
            .control
            .tools
            .lock()
            .unwrap()
            .iter()
            .map(|name| Tool::new(name.clone(), "stub downstream tool", obj.clone()))
            .collect();
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: rmcp::service::RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        match request.name.as_ref() {
            "refuses" => Err(ErrorData::invalid_params(
                "`depth` must be between 1 and 5",
                None,
            )),
            "fails_internally" => Err(ErrorData::internal_error(
                "sample lookup: error returned from database: relation \
                 \"stub_private_table\" does not exist",
                None,
            )),
            "hangs" => {
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                unreachable!("the gateway abandons the call long before this")
            }
            other => Ok(CallToolResult::success(vec![ContentBlock::text(format!(
                "stub handled `{other}`"
            ))])
            .into()),
        }
    }
}

/// Serve a [`DynStub`] advertising `tools` on an ephemeral loopback port.
async fn spawn_dyn_stub(tools: &[&str]) -> (String, StubControl) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let control = StubControl {
        tools: Arc::new(Mutex::new(Vec::new())),
        down: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    };
    control.set_tools(tools);

    let for_factory = control.clone();
    let service = StreamableHttpService::new(
        move || {
            Ok(DynStub {
                control: for_factory.clone(),
            })
        },
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default(),
    );
    let for_mw = control.clone();
    let router: Router =
        Router::new()
            .nest_service("/mcp", service)
            .layer(axum::middleware::from_fn(
                move |req: axum::extract::Request, next: axum::middleware::Next| {
                    let down = for_mw.down.clone();
                    async move {
                        if down.load(std::sync::atomic::Ordering::SeqCst) {
                            return axum::response::IntoResponse::into_response(
                                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                            );
                        }
                        next.run(req).await
                    }
                },
            ));
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (addr, control)
}

fn tool_names(federation: &SharedFederation) -> Vec<String> {
    let mut names: Vec<String> = federation
        .list_federated_tools()
        .iter()
        .map(|t| t.name.to_string())
        .collect();
    names.sort();
    names
}

/// A healthy extension's tool list is re-read on every tick: an added tool is
/// routed, and a removed one stops being advertised AND routed.
#[tokio::test]
async fn a_tick_picks_up_a_mounted_extensions_changed_tool_list() {
    let (addr, control) = spawn_dyn_stub(&["ping", "old_tool"]).await;
    let federation = SharedFederation::new(
        FederationRegistry::build(vec![cfg("episcience", &addr, Some("es_"))], "discovery-tok")
            .await
            .unwrap()
            .with_token_exchange(exchange().await),
    );
    assert_eq!(tool_names(&federation), ["es_old_tool", "es_ping"]);

    // The extension is redeployed with one tool added and one removed.
    control.set_tools(&["ping", "new_tool"]);
    federation.reconnect_tick().await;

    assert_eq!(
        tool_names(&federation),
        ["es_new_tool", "es_ping"],
        "the gateway must advertise the extension's CURRENT tools, not its boot-time list"
    );
    assert!(
        federation.route_config("es_new_tool").is_some(),
        "a tool added after mount must be routed, not reported as unknown"
    );
    assert!(
        federation.route_config("es_old_tool").is_none(),
        "a tool the extension no longer exports must not keep a route"
    );
    let result = federation
        .invoke("es_new_tool", &caller(), None)
        .await
        .expect("the newly routed tool is callable");
    assert_eq!(
        result.content[0].as_text().unwrap().text,
        "stub handled `new_tool`"
    );
}

/// An extension that stops answering is demoted on the next tick (no tools, no
/// routes, named as an unhealthy candidate) and revived by a later one.
#[tokio::test]
async fn a_tick_demotes_an_extension_that_died_and_a_later_one_revives_it() {
    let (addr, control) = spawn_dyn_stub(&["ping"]).await;
    let federation = SharedFederation::new(
        FederationRegistry::build(vec![cfg("episcience", &addr, Some("es_"))], "discovery-tok")
            .await
            .unwrap()
            .with_token_exchange(exchange().await),
    );
    assert_eq!(tool_names(&federation), ["es_ping"]);

    control.set_down(true);
    federation.reconnect_tick().await;
    assert!(
        federation.list_federated_tools().is_empty(),
        "a dead extension's tools must not stay advertised"
    );
    assert!(federation.route_config("es_ping").is_none());
    assert_eq!(
        federation.unhealthy_extension_candidates("es_ping"),
        vec!["episcience".to_string()],
        "the demoted extension is what the unknown-tool error should name"
    );

    control.set_down(false);
    federation.reconnect_tick().await;
    assert_eq!(
        tool_names(&federation),
        ["es_ping"],
        "the extension is back, so the next tick must route it again"
    );
    federation
        .invoke("es_ping", &caller(), None)
        .await
        .expect("a revived extension is callable");
}

/// A call that cannot even reach its extension demotes it immediately, without
/// waiting for the timer.
#[tokio::test]
async fn an_invoke_that_cannot_reach_the_extension_demotes_it() {
    let (addr, control) = spawn_dyn_stub(&["ping"]).await;
    let federation = SharedFederation::new(
        FederationRegistry::build(vec![cfg("episcience", &addr, None)], "discovery-tok")
            .await
            .unwrap()
            .with_token_exchange(exchange().await),
    );
    control.set_down(true);

    let err = federation
        .invoke("ping", &caller(), None)
        .await
        .expect_err("the extension is down");
    assert!(
        err.is_unreachable(),
        "a refused handshake is an unreachable extension, got {err:?}"
    );
    assert!(
        federation.route_config("ping").is_none(),
        "the unreachable extension must stop being routed at once"
    );

    let answer = epigraph_mcp::errors::federated_call_error("episcience", "ping", err);
    assert!(
        answer
            .message
            .contains("extension `episcience` is unavailable"),
        "the caller is told WHICH extension is down: {}",
        answer.message
    );
    assert!(
        !answer.message.contains(&addr),
        "the dialled address is deployment topology and stays in the log: {}",
        answer.message
    );
}

/// The extension's own JSON-RPC error reaches the caller unchanged.
#[tokio::test]
async fn a_downstream_tool_error_reaches_the_caller_with_its_code_and_message() {
    let (addr, _control) = spawn_dyn_stub(&["refuses"]).await;
    let federation = SharedFederation::new(
        FederationRegistry::build(vec![cfg("episcience", &addr, None)], "discovery-tok")
            .await
            .unwrap()
            .with_token_exchange(exchange().await),
    );

    let err = federation
        .invoke("refuses", &caller(), None)
        .await
        .expect_err("the stub refuses this tool");
    assert!(
        !err.is_unreachable(),
        "an extension that answered with an error was reached"
    );
    assert!(
        federation.route_config("refuses").is_some(),
        "a tool error says nothing about the extension's health"
    );

    let answer = epigraph_mcp::errors::federated_call_error("episcience", "refuses", err);
    assert_eq!(
        answer.code,
        rmcp::model::ErrorCode::INVALID_PARAMS,
        "the downstream's own error code, not INTERNAL_ERROR"
    );
    assert_eq!(
        answer.message, "`depth` must be between 1 and 5",
        "the downstream's own message, which is what lets the caller fix the call"
    );
}

/// A downstream's INTERNAL error is the one answer not passed through: its
/// message is where a downstream that does not redact puts its driver text,
/// which this server keeps from callers (`errors.rs`). The caller is told
/// which extension failed, still as an internal error, and not what the
/// downstream's database said. Operator ruling of 2026-11-16: redact.
///
/// Mutation: drop the `INTERNAL_ERROR` arm in `federated_call_error` -> the
/// stub's "stub_private_table" reaches the caller, and this fails.
#[tokio::test]
async fn a_downstream_internal_error_is_redacted_and_names_the_extension() {
    let (addr, _control) = spawn_dyn_stub(&["fails_internally"]).await;
    let federation = SharedFederation::new(
        FederationRegistry::build(vec![cfg("episcience", &addr, None)], "discovery-tok")
            .await
            .unwrap()
            .with_token_exchange(exchange().await),
    );

    let err = federation
        .invoke("fails_internally", &caller(), None)
        .await
        .expect_err("the stub fails this tool internally");
    assert!(
        matches!(
            &err,
            epigraph_mcp::federation::client::FederationError::Downstream(d)
                if d.message.contains("stub_private_table")
        ),
        "CALIBRATION: the downstream's own answer carries the driver text: {err:?}"
    );
    assert!(
        federation.route_config("fails_internally").is_some(),
        "an internal error says nothing about the extension's health"
    );

    let answer = epigraph_mcp::errors::federated_call_error("episcience", "fails_internally", err);
    assert_eq!(
        answer.code,
        rmcp::model::ErrorCode::INTERNAL_ERROR,
        "still an internal error"
    );
    assert!(
        !answer.message.contains("stub_private_table") && !answer.message.contains("database"),
        "a downstream's internal error text must not reach the caller: {}",
        answer.message
    );
    assert!(
        answer
            .message
            .contains("internal error in extension `episcience`"),
        "the caller is told which extension failed: {}",
        answer.message
    );
    assert_eq!(
        answer.data,
        Some(serde_json::json!({ "kind": "internal", "code": null })),
        "no downstream data is forwarded, only the gateway's own kind"
    );
}

/// A downstream that accepts a call and never answers is abandoned at the
/// configured bound instead of holding the caller's request open.
#[tokio::test]
async fn a_call_the_downstream_never_answers_times_out() {
    let (addr, _control) = spawn_dyn_stub(&["hangs"]).await;
    let federation = SharedFederation::new(
        FederationRegistry::build(vec![cfg("episcience", &addr, None)], "discovery-tok")
            .await
            .unwrap()
            .with_token_exchange(exchange().await)
            .with_call_timeout(std::time::Duration::from_millis(300)),
    );

    let started = std::time::Instant::now();
    let err = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        federation.invoke("hangs", &caller(), None),
    )
    .await
    .expect("the gateway's own bound must end the call; this outer one is the test's backstop")
    .expect_err("a call that never answers is an error");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "abandoned near the 300ms bound, not at the backstop"
    );
    assert!(
        matches!(
            err,
            epigraph_mcp::federation::client::FederationError::CallTimeout { .. }
        ),
        "got {err:?}"
    );
    assert!(
        federation.route_config("hangs").is_some(),
        "a slow answer is not an unreachable extension"
    );

    let answer = epigraph_mcp::errors::federated_call_error("episcience", "hangs", err);
    assert!(
        answer.message.contains("did not answer `hangs`"),
        "{}",
        answer.message
    );
}

// ── Unknown/unavailable tool attribution (backlog ee50d10d) ────────────────
//
// `attach_blob` is a FEDERATED episcience tool — `grep -rn attach_blob
// crates/` finds nothing in this workspace. While episcience was unmounted,
// every call for it fell through `call_tool`'s federation branch into
// `enforce_tool_scope`'s deny-by-default arm and came back as
// "Forbidden: tool 'attach_blob' is not authorized (no scope mapping)" —
// an AUTHORIZATION verdict on a call whose credentials were never examined.
// It was filed as an authorization regression for exactly that reason.

/// An unhealthy extension whose configured `prefix=` matches the requested
/// name is named as the likely owner.
///
/// End-to-end against a real registry (unreachable address => mounted
/// unhealthy), not against the pure rule alone: the unit tests in
/// `federation::candidate_tests` pin the narrowing logic, and this pins that
/// `unhealthy_extension_candidates` actually reaches an unhealthy mount.
#[tokio::test]
async fn an_unhealthy_extension_owning_the_prefix_is_named_as_the_candidate() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let dead_addr = format!("127.0.0.1:{port}");

    let registry = FederationRegistry::build(
        vec![cfg("episcience", &dead_addr, Some("es_"))],
        "discovery-tok",
    )
    .await
    .expect("an unreachable extension must not fail the build")
    .with_token_exchange(exchange().await);
    let shared = SharedFederation::new(registry);

    assert_eq!(
        shared.unhealthy_extension_candidates("es_attach_blob"),
        vec!["episcience".to_string()],
        "a down extension that owns the prefix is the diagnosis for an \
         unroutable name"
    );
}

/// A healthy registry names nobody: there is no unreachable extension to blame,
/// and inventing one would be as misleading as the authz message this replaces.
#[tokio::test]
async fn a_healthy_registry_names_no_unhealthy_candidate() {
    let (addr, _slot) = spawn_stub("ping").await;
    let registry = FederationRegistry::build(vec![cfg("episcience", &addr, None)], "discovery-tok")
        .await
        .expect("build")
        .with_token_exchange(exchange().await);
    let shared = SharedFederation::new(registry);

    assert!(
        shared
            .unhealthy_extension_candidates("attach_blob")
            .is_empty(),
        "nothing is down, so nothing may be blamed"
    );
}

/// The message is a ROUTING verdict, and must not read as an authorization one.
#[test]
fn unknown_tool_error_reports_routing_not_authorization() {
    let err = epigraph_mcp::EpiGraphMcpFull::unknown_tool_error("attach_blob", &[]);
    let msg = err.message.to_string();

    assert!(
        msg.contains("attach_blob"),
        "must name the tool that did not route: {msg}"
    );
    assert!(
        !msg.contains("no scope mapping"),
        "the old authz-shaped wording is the bug (backlog ee50d10d): {msg}"
    );
    assert!(
        !msg.contains("Forbidden") && !msg.contains("not authorized"),
        "a name that routes nowhere is not an authorization verdict; the \
         caller's scopes were never consulted: {msg}"
    );
    assert!(
        msg.contains("ROUTING failure"),
        "must say what kind of failure this is, or the reader re-derives the \
         wrong one: {msg}"
    );
}

/// With a down extension, the message says which one — the whole point of the
/// candidate lookup. Without that clause the caller still has a dead end.
#[test]
fn unknown_tool_error_names_the_unreachable_extension() {
    let err = epigraph_mcp::EpiGraphMcpFull::unknown_tool_error(
        "attach_blob",
        &["episcience".to_string()],
    );
    let msg = err.message.to_string();

    assert!(
        msg.contains("episcience"),
        "must name the configured-but-unreachable extension: {msg}"
    );
    assert!(
        msg.contains("unreachable"),
        "must say WHY it is being named, not just drop a bare name: {msg}"
    );
}

/// The gateway refuses a downstream reply over 16 MiB instead of buffering it,
/// and still proxies one under the cap.
///
/// This is the behaviour RUSTSEC-2026-0462 is about: rmcp 2.2's client
/// buffered a downstream response of any size. rmcp 3.9 bounds one SSE event
/// at `max_sse_event_size`, which `federation::client::connect` sets from
/// `MAX_RESPONSE_EVENT_BYTES`. The literal 16 MiB is deliberate: moving the cap
/// must fail here and be decided.
///
/// Mutation: in `connect`, set `config.max_sse_event_size = usize::MAX` -> the
/// 17 MiB reply is proxied and this test fails.
#[tokio::test]
async fn a_downstream_reply_over_16_mib_fails_the_call_and_one_under_is_proxied() {
    assert_eq!(
        epigraph_mcp::federation::client::MAX_RESPONSE_EVENT_BYTES,
        16 * 1024 * 1024
    );
    let deadline = std::time::Duration::from_secs(60);

    let (addr, _slot) = spawn_stub("oversized_reply").await;
    let registry = FederationRegistry::build(vec![cfg("big", &addr, None)], "discovery-tok")
        .await
        .expect("build should succeed against a reachable stub")
        .with_token_exchange(exchange().await);
    let outcome = tokio::time::timeout(
        deadline,
        registry.invoke("oversized_reply", &caller(), None),
    )
    .await
    .expect("an oversized reply must fail the call, not hang it");
    // Matched rather than `expect_err`, which would print all 17 MiB.
    match outcome {
        Err(err) => eprintln!("oversized downstream reply refused: {err}"),
        Ok(result) => panic!(
            "a 17 MiB downstream reply must not be proxied; it was ({} bytes of text)",
            result.content[0].as_text().map_or(0, |t| t.text.len())
        ),
    }

    let (addr, _slot) = spawn_stub("large_reply").await;
    let registry = FederationRegistry::build(vec![cfg("big", &addr, None)], "discovery-tok")
        .await
        .expect("build should succeed against a reachable stub")
        .with_token_exchange(exchange().await);
    let result = tokio::time::timeout(deadline, registry.invoke("large_reply", &caller(), None))
        .await
        .expect("a reply under the cap is proxied in time")
        .expect("a 15 MiB downstream reply is under the cap and proxied");
    let text = &result.content[0]
        .as_text()
        .expect("stub returns text content")
        .text;
    assert_eq!(text.len(), 15 * 1024 * 1024);
}

// ── Backlog 351d3def: an extension tool named like a kernel tool ────────────
//
// `call_tool` tries the kernel router first, so an extension tool sharing a
// kernel tool's name could never be called, and the manifest listed the name
// twice. `build` reserves every kernel tool name and refuses the clash, as it
// refuses two extensions exporting the same name. `submit_claim` is a real
// kernel tool, so these tests pin the reserved set `build` actually uses.

/// Mutation: drop the `reserved.contains` check from `build_reserving` (or
/// have `build` reserve an empty set) -> the build succeeds and this fails.
#[tokio::test]
async fn an_extension_exporting_a_kernel_tool_name_fails_build() {
    assert!(
        epigraph_mcp::EpiGraphMcpFull::kernel_tool_names().contains("submit_claim"),
        "CALIBRATION: `submit_claim` is a kernel tool"
    );
    let (addr, _slot) = spawn_stub("submit_claim").await;
    let result =
        FederationRegistry::build(vec![cfg("clashing", &addr, None)], "discovery-tok").await;
    let err = match result {
        Ok(_) => panic!("an extension exporting a kernel tool name must fail the build"),
        Err(e) => e,
    };
    let msg = err.to_string();
    assert!(msg.contains("submit_claim"), "must name the tool: {msg}");
    assert!(msg.contains("clashing"), "must name the extension: {msg}");
    assert!(
        msg.contains("kernel"),
        "must say what it clashes with: {msg}"
    );
    assert!(msg.contains("prefix="), "must name the remedy: {msg}");
}

/// The remedy the refusal names works: under a prefix the name is distinct.
#[tokio::test]
async fn a_prefix_resolves_a_kernel_tool_name_clash() {
    let (addr, _slot) = spawn_stub("submit_claim").await;
    let registry =
        FederationRegistry::build(vec![cfg("clashing", &addr, Some("ext__"))], "discovery-tok")
            .await
            .expect("a prefixed name does not clash with the kernel")
            .with_token_exchange(exchange().await);
    assert!(registry.route("ext__submit_claim").is_some());
    assert!(registry.route("submit_claim").is_none());
}

/// An extension down at boot is checked against nothing then, so the clash
/// first appears at reconnect. The running gateway is not taken down: the
/// kernel-named tool is left unrouted and unlisted, and the rest are routed.
///
/// Mutation: make `without_reserved` keep every tool -> `submit_claim`
/// is routed to the extension and listed twice, and this fails.
#[tokio::test]
async fn a_reconnect_does_not_route_a_kernel_tool_name() {
    let addr = stub::dead_addr().await;
    let federation = SharedFederation::new(
        FederationRegistry::build(vec![cfg("late", &addr, None)], "discovery-tok")
            .await
            .expect("an unreachable extension must not fail the build")
            .with_token_exchange(exchange().await),
    );
    let _control = stub::spawn_controlled_stub_on(&addr, &["submit_claim", "late_probe"]).await;
    federation.reconnect_tick().await;

    let listed: Vec<String> = federation
        .list_federated_tools()
        .iter()
        .map(|t| t.name.to_string())
        .collect();
    assert_eq!(
        listed,
        vec!["late_probe".to_string()],
        "only the non-clashing tool is routed after the reconnect"
    );
    assert!(
        federation.route_config("submit_claim").is_none(),
        "a kernel tool name must never route to an extension"
    );
}

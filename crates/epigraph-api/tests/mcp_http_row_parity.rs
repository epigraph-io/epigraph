//! One reader's rows over MCP and over HTTP, compared (backlog 0af26b81).
//!
//! Every case sends ONE bearer token to both transports: the axum router, and
//! the streamable-HTTP listener `epigraph-mcp --listen` builds, behind its
//! bearer middleware. So each surface resolves its own viewer from the token.
//! The answers are reduced to the ids they name, and each side is compared with
//! the rows that reader may read, not only with the other side: both call the
//! same repository functions, so a filter lost there would leave them equal.
//!
//! | case | MCP | HTTP |
//! |---|---|---|
//! | one hop | `get_neighborhood` | `GET /api/v1/claims/:id/neighborhood?depth=1` |
//! | walk | `traverse` | `GET /api/v1/claims/:id/neighborhood?depth=3` |
//! | derivation chain | `get_provenance` `shape=chain` | `GET /api/v1/claims/:id/provenance-chain` |
//! | lineage | `get_provenance` | `GET /api/v1/lineage/:id` |
//! | evidence cited over a public edge | `get_provenance`, the root's own rows | `GET /api/v1/claims/:id/provenance` |
//! | share, publish | `share_claims_with_team`, `publicize_claims` | `POST /api/v1/claims/{share-with-team,publicize}` |
//! | narrow | `narrow_claims` | `POST /api/v1/claims/narrow` |
//!
//! The readers are a member and a non-member of the group that owns the
//! private rows. The non-member owns private rows of its own beside them, so
//! every read has a root where each reader gets rows the other does not, and
//! two empty answers cannot pass for two right ones.
//!
//! The reads and the previews run in two states. `app role` is the served one:
//! `epigraph_app`, row security in force. `predicate only` stamps the harness
//! role's connections, which row security does not filter, so the predicate in
//! each query decides alone; without it, a query that lost its predicate would
//! be hidden by the policy behind it.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request};
use axum::Router;
use epigraph_api::{create_router, ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

type Names = BTreeSet<String>;

// ── The two surfaces ───────────────────────────────────────────────────────

struct Surfaces {
    state: &'static str,
    router: Router,
    mcp: String,
    client: reqwest::Client,
}

async fn app_role(pool: &PgPool) -> Surfaces {
    let raw = fixture::downgraded_pool(pool, "epigraph_app").await;
    let exempt: bool = sqlx::query_scalar(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&raw)
    .await
    .expect("role");
    assert!(!exempt, "the application role must be under row security");
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    surfaces("app role", raw, scoped).await
}

async fn predicate_only(pool: &PgPool) -> Surfaces {
    let raw = fixture::downgraded_pool(pool, "epigraph_app").await;
    surfaces("predicate only", raw, fixture::scoped_pool(pool).await).await
}

async fn surfaces(state: &'static str, raw: PgPool, scoped: ScopedPool) -> Surfaces {
    let mut app = AppState::with_db(raw.clone(), ApiConfig::default()).with_dev_jwt_fallback();
    app.scoped = Some(scoped.clone());
    let jwt = app.jwt_config.clone();
    Surfaces {
        state,
        router: create_router(app),
        mcp: mcp_listener(raw, scoped, jwt).await,
        client: reqwest::Client::new(),
    }
}

async fn mcp_listener(
    raw: PgPool,
    scoped: ScopedPool,
    jwt: Arc<epigraph_auth::JwtConfig>,
) -> String {
    let revocation = Arc::new(epigraph_mcp::auth::DbAccessTokenRevocation::new(
        raw.clone(),
    ));
    let signer = Arc::new(epigraph_crypto::AgentSigner::from_bytes(&[0x71; 32]).expect("signer"));
    let embedder = Arc::new(
        epigraph_mcp::embed::McpEmbedder::new(raw.clone(), None).with_scoped_pool(scoped.clone()),
    );
    let sessions = epigraph_mcp::SessionFactory::new(
        epigraph_mcp::EpiGraphMcpFull::new_shared(raw, signer, embedder, false)
            .with_scoped_pool(scoped),
    );
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = tcp.local_addr().expect("addr");
    let service =
        epigraph_mcp::http_listener::mcp_http_listener(&addr.to_string(), &[], move || {
            Ok(sessions.session())
        })
        .service;
    let auth = epigraph_mcp::auth::McpAuthState {
        jwt_config: jwt,
        resource_metadata_url: None,
        revocation,
    };
    let router = axum08::Router::new().nest_service("/mcp", service).layer(
        axum08::middleware::from_fn_with_state(auth, epigraph_mcp::auth::bearer_auth_middleware),
    );
    tokio::spawn(async move {
        axum08::serve(tcp, router).await.expect("serve");
    });
    format!("http://{addr}/mcp")
}

/// What a surface answered.
enum Answer {
    Served(Value),
    /// The id names nothing this caller can read.
    NotFound(String),
    /// The caller may read the claim and may not do this to it.
    Refused(String),
}

impl Answer {
    /// The body; `Null` for a not-found, which names no row.
    fn rows(self, what: &str) -> Value {
        match self {
            Self::Served(v) => v,
            Self::NotFound(_) => Value::Null,
            Self::Refused(m) => panic!("{what}: refused: {m}"),
        }
    }
}

impl Surfaces {
    async fn http(&self, token: &str, method: Method, path: &str, body: Option<&Value>) -> Answer {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .expect("request");
        let resp = self.router.clone().oneshot(req).await.expect("response");
        let status = resp.status().as_u16();
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        match status {
            200 => Answer::Served(serde_json::from_str(&text).expect("JSON")),
            404 => Answer::NotFound(text),
            // 401 and a missing scope are a broken test, not a refusal.
            403 | 409 if !text.contains("scope") => Answer::Refused(text),
            _ => panic!("{path}: {status} {text}"),
        }
    }

    async fn get(&self, token: &str, path: &str) -> Value {
        self.http(token, Method::GET, path, None).await.rows(path)
    }

    async fn post(&self, token: &str, session: Option<&str>, body: Value) -> reqwest::Response {
        let mut req = self
            .client
            .post(&self.mcp)
            .bearer_auth(token)
            .header("Accept", "application/json, text/event-stream")
            .json(&body);
        if let Some(s) = session {
            req = req.header("Mcp-Session-Id", s);
        }
        let resp = req.send().await.expect("POST /mcp");
        assert!(resp.status().is_success(), "MCP: {}", resp.status());
        resp
    }

    async fn tool(&self, token: &str, tool: &str, arguments: Value) -> Answer {
        let init = self
            .post(
                token,
                None,
                json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                    "protocolVersion": "2024-11-05", "capabilities": {},
                    "clientInfo": {"name": "row-parity", "version": "0"}}}),
            )
            .await;
        let session = init.headers()["Mcp-Session-Id"]
            .to_str()
            .expect("ascii")
            .to_owned();
        sse_data(init).await;
        let session = Some(session.as_str());
        self.post(
            token,
            session,
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        )
        .await;
        let call = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                          "params": {"name": tool, "arguments": arguments}});
        let answer = sse_data(self.post(token, session, call).await).await;
        if let Some(text) = answer["result"]["content"][0]["text"].as_str() {
            assert_ne!(answer["result"]["isError"], true, "{tool}: {text}");
            return Answer::Served(serde_json::from_str(text).expect("tool JSON"));
        }
        let message = answer["error"]["message"].as_str().unwrap_or_default();
        match answer["error"]["code"].as_i64() {
            Some(-32602) if message.contains("not found") => Answer::NotFound(message.into()),
            Some(-32600) if !message.contains("scope") => Answer::Refused(message.into()),
            _ => panic!("{tool}: {answer}"),
        }
    }

    async fn read_tool(&self, token: &str, tool: &str, arguments: Value) -> Value {
        self.tool(token, tool, arguments).await.rows(tool)
    }
}

/// The first complete SSE `data:` payload of `resp`.
async fn sse_data(mut resp: reqwest::Response) -> Value {
    let mut acc = String::new();
    let wait = std::time::Duration::from_secs(60);
    while let Ok(Ok(Some(bytes))) = tokio::time::timeout(wait, resp.chunk()).await {
        acc.push_str(&String::from_utf8_lossy(&bytes));
        for line in acc.lines().filter_map(|l| l.strip_prefix("data:")) {
            if let Ok(v) = serde_json::from_str(line.trim()) {
                return v;
            }
        }
    }
    panic!("no SSE data: {acc}");
}

// ── Readers and rows ───────────────────────────────────────────────────────

/// A person signed in as themselves, with the group that owns their private
/// rows here.
struct Reader {
    who: &'static str,
    id: Uuid,
    home: Uuid,
    team: Uuid,
    token: String,
}

/// A registered person who administers a team of their own.
async fn reader(pool: &PgPool, who: &'static str) -> Reader {
    let (id, home) = fixture::seed_human_operator(pool, who).await;
    let team = fixture::verb_team_group(pool, who, id).await;
    Reader {
        who,
        id,
        home,
        team,
        token: token_for(id),
    }
}

fn token_for(person: Uuid) -> String {
    common::mint_person_token(&["claims:read", "claims:write"], person)
}

/// The seeded rows, by the name the expectations use. An edge is named
/// `source>target`.
struct Rows<'a> {
    pool: &'a PgPool,
    author: Uuid,
    names: HashMap<String, String>,
    ids: HashMap<String, Uuid>,
    /// Rows only this group reads.
    private: Vec<(Uuid, Uuid)>,
}

impl<'a> Rows<'a> {
    fn new(pool: &'a PgPool, author: Uuid) -> Self {
        Self {
            pool,
            author,
            names: HashMap::new(),
            ids: HashMap::new(),
            private: Vec::new(),
        }
    }

    fn record(&mut self, name: &str, id: Uuid, group: Option<Uuid>) {
        self.names.insert(id.to_string(), name.to_string());
        self.ids.insert(name.to_string(), id);
        self.private.extend(group.map(|g| (id, g)));
    }

    fn id(&self, name: &str) -> Uuid {
        self.ids[name]
    }

    fn name(&self, id: &Value) -> String {
        let id = id.as_str().unwrap_or_else(|| panic!("an id: {id}"));
        let id = id.rsplit(':').next().unwrap_or(id);
        let unseeded = || format!("unseeded {id}");
        self.names.get(id).cloned().unwrap_or_else(unseeded)
    }

    /// The names of `rows[key]`.
    fn named(&self, rows: &Value, key: &str) -> Names {
        list(rows).map(|r| self.name(&r[key])).collect()
    }

    /// `rows` as `source>target`.
    fn links(&self, rows: &Value, source: &str, target: &str) -> Names {
        list(rows)
            .map(|r| format!("{}>{}", self.name(&r[source]), self.name(&r[target])))
            .collect()
    }

    /// A claim, public or `group`'s.
    async fn claim(&mut self, name: &str, group: Option<Uuid>) {
        let text = format!("row parity: {name}, {}", Uuid::new_v4());
        let id = match group {
            None => fixture::seed_public_claim(self.pool, self.author, &text).await,
            Some(g) => fixture::seed_group_claim(self.pool, self.author, g, &text).await,
        };
        self.record(name, id, group);
    }

    /// An edge with the tenancy the insert trigger derives from its ends.
    async fn edge(&mut self, source: &str, target: &str, relationship: &str) {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
        )
        .bind(self.id(source))
        .bind(self.id(target))
        .bind(relationship)
        .fetch_one(self.pool)
        .await
        .expect("seed edge");
        self.record(&format!("{source}>{target}"), id, None);
    }

    /// [`Self::edge`], then its own tenancy set: public, or `group`'s.
    async fn edge_owned(&mut self, source: &str, target: &str, group: Option<Uuid>) {
        self.edge(source, target, "supports").await;
        let name = format!("{source}>{target}");
        self.set_tenancy("edges", &name, group).await;
        if let Some(g) = group {
            self.private.push((self.id(&name), g));
        }
    }

    async fn set_tenancy(&self, table: &str, name: &str, group: Option<Uuid>) {
        let owner = match group {
            Some(g) => g,
            None => fixture::world_group(self.pool).await,
        };
        let single_owner = if table == "edges" {
            ", co_owner_group_id = NULL"
        } else {
            ""
        };
        let done = sqlx::query(&format!(
            "UPDATE {table} SET visibility = $2, owner_group_id = $3{single_owner} WHERE id = $1"
        ))
        .bind(self.id(name))
        .bind(if group.is_some() { "group" } else { "public" })
        .bind(owner)
        .execute(self.pool)
        .await
        .expect("set tenancy");
        assert_eq!(done.rows_affected(), 1, "{table} {name}");
    }

    /// A trace of `claim`, `group`'s.
    async fn trace(&mut self, name: &str, claim: &str, group: Option<Uuid>) {
        let id = fixture::seed_reasoning_trace(self.pool, self.id(claim), "deductive").await;
        self.record(name, id, group);
        self.set_tenancy("reasoning_traces", name, group).await;
    }

    /// Evidence of `claim`, cited over a PUBLIC edge, so only the evidence row's
    /// own tenancy hides it. The row takes its claim's tenancy, and inserting
    /// another row of that claim gives it back: call [`Self::set_tenancy`] with
    /// `group` when all of them are in.
    async fn evidence(&mut self, name: &str, claim: &str, kind: &str, group: Option<Uuid>) {
        let id = fixture::seed_evidence(self.pool, self.id(claim), kind).await;
        self.record(name, id, group);
        let cited: Uuid = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'evidence', 'DERIVED_FROM') RETURNING id",
        )
        .bind(self.id(claim))
        .bind(id)
        .fetch_one(self.pool)
        .await
        .expect("cite evidence");
        let edge = format!("{claim}>{name}");
        self.record(&edge, cited, None);
        self.set_tenancy("edges", &edge, None).await;
    }

    /// Every row recorded as private is stored as that group's: a later seed
    /// or a trigger did not move it.
    async fn assert_seeded(&self) {
        let mut moved = Vec::new();
        for (id, group) in &self.private {
            let stored: (String, String, Uuid) = sqlx::query_as(
                "SELECT 'claim', visibility::text, owner_group_id FROM claims WHERE id = $1 \
                 UNION ALL SELECT 'edge', visibility::text, owner_group_id FROM edges WHERE id = $1 \
                 UNION ALL SELECT 'evidence', visibility::text, owner_group_id FROM evidence WHERE id = $1 \
                 UNION ALL SELECT 'trace', visibility::text, owner_group_id FROM reasoning_traces WHERE id = $1",
            )
            .bind(id)
            .fetch_one(self.pool)
            .await
            .expect("a seeded row");
            if (stored.1.as_str(), stored.2) != ("group", *group) {
                moved.push(format!("{} {stored:?}", self.names[&id.to_string()]));
            }
        }
        assert!(moved.is_empty(), "not as seeded: {moved:?}");
    }

    async fn tenancy(&self, name: &str) -> (String, Uuid) {
        sqlx::query_as("SELECT visibility::text, owner_group_id FROM claims WHERE id = $1")
            .bind(self.id(name))
            .fetch_one(self.pool)
            .await
            .expect("tenancy")
    }
}

fn list(rows: &Value) -> std::slice::Iter<'_, Value> {
    match rows {
        Value::Null => [].iter(),
        rows => rows
            .as_array()
            .unwrap_or_else(|| panic!("a list: {rows}"))
            .iter(),
    }
}

fn names(want: &str) -> Names {
    want.split_whitespace().map(str::to_string).collect()
}

/// Every mismatch of a run, so one failure shows all the rows that differ.
#[derive(Default)]
struct Mismatches(Vec<String>);

impl Mismatches {
    fn compare(&mut self, case: &str, surface: &str, got: &Names, want: &Names) {
        if got != want {
            let extra: Vec<_> = got.difference(want).collect();
            let missing: Vec<_> = want.difference(got).collect();
            self.0.push(format!(
                "{case}: {surface}: extra {extra:?}, missing {missing:?}"
            ));
        }
    }

    /// No id of a row private to another group appears anywhere in `body`,
    /// the asked id aside.
    fn no_foreign_id(&mut self, case: &str, surface: &str, body: &Value, asked: Uuid, r: &View) {
        let text = body.to_string();
        for (id, group) in &r.rows.private {
            if *id != asked && *group != r.group && text.contains(&id.to_string()) {
                let name = &r.rows.names[&id.to_string()];
                self.0.push(format!("{case}: {surface}: names {name}"));
            }
        }
    }

    fn finish(self) {
        assert!(self.0.is_empty(), "\n{}", self.0.join("\n"));
    }
}

/// The rows as the reader whose private group is `group` meets them.
struct View<'a> {
    rows: &'a Rows<'a>,
    group: Uuid,
}

// ── Traversal and provenance ───────────────────────────────────────────────

/// One read, on both surfaces.
#[derive(Debug, Clone, Copy)]
enum Read {
    Neighborhood,
    Traverse,
    Chain,
    Lineage,
    Cited,
    /// The BBAs on the frame named `frame` (backlog 5d0f3d49).
    Bbas,
}

impl Read {
    /// Each surface's body, and the rows it names: `[MCP, HTTP]`.
    async fn both(
        self,
        s: &Surfaces,
        token: &str,
        rows: &Rows<'_>,
        id: Uuid,
    ) -> [(Value, Names); 2] {
        let (mcp, http) = match self {
            Self::Neighborhood => (
                s.read_tool(
                    token,
                    "get_neighborhood",
                    json!({"node_id": id, "include_retired": true, "limit": 200}),
                )
                .await,
                s.get(
                    token,
                    &format!("/api/v1/claims/{id}/neighborhood?depth=1&include_retired=true"),
                )
                .await,
            ),
            Self::Traverse => (
                s.read_tool(
                    token,
                    "traverse",
                    json!({"start_id": id, "max_depth": 3, "limit": 100}),
                )
                .await,
                s.get(
                    token,
                    &format!("/api/v1/claims/{id}/neighborhood?depth=3&include_retired=true"),
                )
                .await,
            ),
            Self::Chain => (
                s.read_tool(
                    token,
                    "get_provenance",
                    json!({"claim_id": id, "shape": "chain", "max_depth": 4}),
                )
                .await,
                s.get(
                    token,
                    &format!("/api/v1/claims/{id}/provenance-chain?max_depth=4"),
                )
                .await,
            ),
            Self::Lineage => (
                s.read_tool(
                    token,
                    "get_provenance",
                    json!({"claim_id": id, "max_depth": 5, "max_nodes": 50}),
                )
                .await,
                s.get(
                    token,
                    &format!("/api/v1/lineage/{id}?direction=ancestors&max_depth=5&max_nodes=50"),
                )
                .await,
            ),
            Self::Cited => (
                s.read_tool(token, "get_provenance", json!({"claim_id": id}))
                    .await,
                s.get(token, &format!("/api/v1/claims/{id}/provenance"))
                    .await,
            ),
            Self::Bbas => {
                let frame = rows.id("frame");
                let args = json!({"claim_id": id, "frame_id": frame});
                let path = format!("/api/v1/claims/{id}/bbas?frame_id={frame}");
                (
                    s.tool(token, "list_claim_bbas", args)
                        .await
                        .rows("list_claim_bbas"),
                    s.http(token, Method::GET, &path, None).await.rows(&path),
                )
            }
        };
        for body in [&mcp, &http] {
            assert_ne!(body["truncated"], true, "{self:?}: a cut answer: {body}");
        }
        let named = match self {
            Self::Bbas => [&mcp, &http].map(|b| rows.named(&b["items"], "mass_function_id")),
            Self::Neighborhood => [
                rows.named(&mcp["edges"], "edge_id"),
                rows.named(&http["edges"], "id"),
            ],
            Self::Traverse => {
                // The HTTP body lists the neighbours, not the start.
                let start = rows.name(&json!(id));
                let mut walked = rows.named(&mcp["nodes"], "id");
                walked.remove(&start);
                walked.extend(rows.links(&mcp["edges"], "source_id", "target_id"));
                let mut near: Names = list(&http["connected_entity_ids"])
                    .map(|n| rows.name(n))
                    .collect();
                near.extend(rows.links(&http["edges"], "source_id", "target_id"));
                [walked, near]
            }
            Self::Chain => [&mcp, &http].map(|b| {
                let mut chain = rows.named(&b["nodes"], "id");
                chain.extend(rows.links(&b["edges"], "source", "target"));
                chain
            }),
            Self::Lineage => {
                let mut bundle = rows.named(&mcp["entities"], "@id");
                for claim in list(&mcp["entities"]) {
                    let child = rows.name(&claim["@id"]);
                    let parents = list(&claim["parent_ids"]);
                    bundle.extend(parents.map(|p| format!("{}>{child}", rows.name(p))));
                }
                let mut lineage = rows.named(&http["nodes"], "claim_id");
                for node in list(&http["nodes"]) {
                    lineage.extend(rows.named(&node["evidence"], "id"));
                    if !node["trace"].is_null() {
                        lineage.insert(rows.name(&node["trace"]["id"]));
                    }
                }
                lineage.extend(rows.links(&http["edges"], "source_id", "target_id"));
                [bundle, lineage]
            }
            Self::Cited => {
                let of_root = json!(format!("claim:{id}"));
                let bundle = list(&mcp["entities"])
                    .filter(|e| e["claim_id"] == of_root)
                    .map(|e| rows.name(&e["@id"]))
                    .collect();
                let steps = list(&http["chains"])
                    .flat_map(|c| list(&c["path"]))
                    .filter(|step| step["entity_type"] != "claim")
                    .map(|step| rows.name(&step["id"]))
                    .collect();
                [bundle, steps]
            }
        };
        let [m, h] = named;
        [(mcp, m), (http, h)]
    }
}

/// Two outgoing trees: `root`, public, with both groups' rows under it, and
/// `sealed`, the member's group's, with a public claim under it.
async fn seed_traversal(rows: &mut Rows<'_>, member: Uuid, other: Uuid) {
    for (name, group) in [
        ("root", None),
        ("near", None),
        ("far", None),
        ("edge-hidden", None),
        ("behind-private", None),
        ("private", Some(member)),
        ("private-far", Some(member)),
        ("others", Some(other)),
        ("sealed", Some(member)),
        ("under-sealed", None),
    ] {
        rows.claim(name, group).await;
    }
    for (source, target) in [
        ("root", "near"),
        ("near", "far"),
        ("root", "private"),
        ("private", "behind-private"),
        ("near", "private-far"),
        ("root", "others"),
        ("sealed", "under-sealed"),
    ] {
        rows.edge(source, target, "supports").await;
    }
    // Both ends public: only the edge's own tenancy hides it.
    rows.edge_owned("near", "edge-hidden", Some(member)).await;
}

/// `goal` and its ancestors, with evidence and traces.
async fn seed_provenance(rows: &mut Rows<'_>, member: Uuid, other: Uuid) {
    for (name, group) in [
        ("goal", None),
        ("basis", None),
        ("basis-edge-hidden", None),
        ("basis-behind", None),
        ("basis-private", Some(member)),
        ("basis-deep", Some(member)),
        ("basis-public-edge", Some(member)),
        ("basis-others", Some(other)),
    ] {
        rows.claim(name, group).await;
    }
    for (source, target) in [
        ("basis", "goal"),
        ("basis-private", "goal"),
        ("basis-behind", "basis-private"),
        ("basis-deep", "basis"),
        ("basis-others", "goal"),
    ] {
        rows.edge(source, target, "supports").await;
    }
    rows.edge_owned("basis-edge-hidden", "goal", Some(member))
        .await;
    // A public edge from a private claim: only the claim's tenancy hides it.
    rows.edge_owned("basis-public-edge", "goal", None).await;

    rows.trace("goal-trace", "goal", None).await;
    rows.trace("basis-trace", "basis", Some(member)).await;
    rows.trace("private-trace", "basis-private", Some(member))
        .await;
    let evidence = [
        ("goal-evidence", "goal", "document", None),
        ("goal-evidence-private", "goal", "testimony", Some(member)),
        ("goal-evidence-others", "goal", "figure", Some(other)),
        (
            "private-evidence",
            "basis-private",
            "document",
            Some(member),
        ),
    ];
    for (name, claim, kind, group) in evidence {
        rows.evidence(name, claim, kind, group).await;
    }
    for (name, _, _, group) in evidence {
        rows.set_tenancy("evidence", name, group).await;
    }

    // BBAs take their claim's tenancy, so only the evidence a BBA cites hides
    // it on the public `goal`.
    let frame = fixture::seed_frame(rows.pool, &format!("row-parity-{}", Uuid::new_v4())).await;
    rows.record("frame", frame, None);
    for (name, claim, cites) in [
        ("goal-bba", "goal", None),
        ("goal-bba-evidence", "goal", Some("goal-evidence")),
        ("goal-bba-private", "goal", Some("goal-evidence-private")),
        ("goal-bba-others", "goal", Some("goal-evidence-others")),
        ("private-bba", "basis-private", None),
    ] {
        let (agent, _) = fixture::seed_agent_with_group(rows.pool, name).await;
        let id = fixture::seed_mass_function(rows.pool, rows.id(claim), frame, agent).await;
        sqlx::query("UPDATE mass_functions SET evidence_id = $2 WHERE id = $1")
            .bind(id)
            .bind(cites.map(|e| rows.id(e)))
            .execute(rows.pool)
            .await
            .expect("cite the evidence");
        rows.record(name, id, None);
    }
}

/// `(read, asked claim, the member's rows, the non-member's rows)`.
const READS: &[(Read, &str, &str, &str)] = &[
    (
        Read::Neighborhood,
        "root",
        "root>near root>private",
        "root>near root>others",
    ),
    (
        Read::Neighborhood,
        "near",
        "root>near near>far near>private-far near>edge-hidden",
        "root>near near>far",
    ),
    (Read::Neighborhood, "sealed", "sealed>under-sealed", ""),
    (
        Read::Traverse,
        "root",
        "near far private private-far behind-private edge-hidden root>near near>far \
         root>private near>private-far private>behind-private near>edge-hidden",
        "near far others root>near near>far root>others",
    ),
    (
        Read::Traverse,
        "sealed",
        "under-sealed sealed>under-sealed",
        "",
    ),
    (
        Read::Chain,
        "goal",
        "goal basis basis-edge-hidden basis-behind basis-private basis-deep basis-public-edge \
         basis>goal basis-edge-hidden>goal basis-behind>basis-private basis-private>goal \
         basis-deep>basis basis-public-edge>goal",
        "goal basis basis-others basis>goal basis-others>goal",
    ),
    (
        Read::Chain,
        "basis-private",
        "basis-private basis-behind basis-behind>basis-private",
        "",
    ),
    (
        Read::Lineage,
        "goal",
        "goal basis basis-edge-hidden basis-behind basis-private basis-deep basis-public-edge \
         basis>goal basis-edge-hidden>goal basis-behind>basis-private basis-private>goal \
         basis-deep>basis basis-public-edge>goal goal-trace basis-trace private-trace \
         goal-evidence goal-evidence-private private-evidence",
        "goal basis basis-others basis>goal basis-others>goal goal-trace goal-evidence \
         goal-evidence-others",
    ),
    (
        Read::Lineage,
        "basis-private",
        "basis-private basis-behind basis-behind>basis-private private-trace private-evidence",
        "",
    ),
    (
        Read::Cited,
        "goal",
        "goal-trace goal-evidence goal-evidence-private",
        "goal-trace goal-evidence goal-evidence-others",
    ),
    (Read::Cited, "basis", "basis-trace", ""),
    (
        Read::Cited,
        "basis-private",
        "private-trace private-evidence",
        "",
    ),
    (
        Read::Bbas,
        "goal",
        "goal-bba goal-bba-evidence goal-bba-private",
        "goal-bba goal-bba-evidence goal-bba-others",
    ),
    (Read::Bbas, "basis-private", "private-bba", ""),
];

#[sqlx::test(migrations = "../../migrations")]
async fn a_reader_gets_the_same_graph_and_provenance_rows_from_both_surfaces(pool: PgPool) {
    let (author, _) = fixture::seed_agent_with_group(&pool, "parity-author").await;
    let member = reader(&pool, "member").await;
    let other = reader(&pool, "non-member").await;
    let mut rows = Rows::new(&pool, author);
    seed_traversal(&mut rows, member.team, other.team).await;
    seed_provenance(&mut rows, member.team, other.team).await;
    rows.assert_seeded().await;

    let mut wrong = Mismatches::default();
    for s in [app_role(&pool).await, predicate_only(&pool).await] {
        for &(read, asked, members, others) in READS {
            for (r, want) in [(&member, members), (&other, others)] {
                let case = format!("{} / {read:?} of {asked} / {}", s.state, r.who);
                let view = View {
                    rows: &rows,
                    group: r.team,
                };
                let asked = rows.id(asked);
                let answers = read.both(&s, &r.token, &rows, asked).await;
                for (surface, (body, got)) in ["MCP", "HTTP"].into_iter().zip(answers) {
                    wrong.compare(&case, surface, &got, &names(want));
                    wrong.no_foreign_id(&case, surface, &body, asked, &view);
                }
            }
        }
    }
    wrong.finish();
}

// ── The operations that change visibility ──────────────────────────────────

#[derive(Debug, Clone, Copy)]
enum Act {
    Share,
    Publicize,
    NarrowToPrivate,
    NarrowToGroup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Via {
    Mcp,
    Http,
}

impl Act {
    /// The one JSON body both surfaces take: `args`, and what this act adds.
    fn body(self, mut args: Value, team: Uuid) -> Value {
        args["reason"] = json!("row parity");
        match self {
            Self::Share => args["group_id"] = json!(team),
            Self::Publicize => {}
            Self::NarrowToPrivate => args["to"] = json!("private"),
            Self::NarrowToGroup => args["to"] = json!("group"),
        }
        args
    }

    async fn run(self, s: &Surfaces, via: Via, token: &str, body: &Value) -> Answer {
        let (tool, path) = match self {
            Self::Share => ("share_claims_with_team", "share-with-team"),
            Self::Publicize => ("publicize_claims", "publicize"),
            Self::NarrowToPrivate | Self::NarrowToGroup => ("narrow_claims", "narrow"),
        };
        match via {
            Via::Mcp => s.tool(token, tool, body.clone()).await,
            Via::Http => {
                let path = format!("/api/v1/claims/{path}");
                s.http(token, Method::POST, &path, Some(body)).await
            }
        }
    }
}

/// The previews of a share and of a publish, walked from a root, name the
/// same claims and the same boundaries (`!name`) on both surfaces, and never
/// a claim the caller cannot read. `<not found>` is the refusal of a root the
/// caller cannot read.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_or_publish_preview_names_the_same_claims_on_both_surfaces(pool: PgPool) {
    let (author, _) = fixture::seed_agent_with_group(&pool, "parity-author").await;
    let member = reader(&pool, "member").await;
    let other = reader(&pool, "non-member").await;
    let mut rows = Rows::new(&pool, author);
    for (name, group) in [
        ("public", None),
        ("m-draft", Some(member.home)),
        ("m-draft-child", Some(member.home)),
        ("o-draft", Some(other.home)),
        ("o-draft-child", Some(other.home)),
        ("m-team", Some(member.team)),
        ("m-team-child", Some(member.team)),
        ("o-team", Some(other.team)),
        ("o-team-child", Some(other.team)),
    ] {
        rows.claim(name, group).await;
    }
    for (source, target) in [
        ("m-draft", "m-draft-child"),
        ("m-draft", "public"),
        ("m-draft", "o-draft"),
        ("o-draft", "o-draft-child"),
        ("o-draft", "public"),
        ("o-draft", "m-draft-child"),
        ("m-team", "m-team-child"),
        ("m-team", "o-team"),
        ("o-team", "o-team-child"),
        ("o-team", "m-team-child"),
        ("public", "m-team"),
        ("public", "o-team"),
    ] {
        rows.edge(source, target, "decomposes_to").await;
    }

    const HIDDEN: &str = "<not found>";
    let cases = [
        (
            Act::Share,
            "m-draft",
            "m-draft m-draft-child !public",
            HIDDEN,
        ),
        (
            Act::Share,
            "o-draft",
            HIDDEN,
            "o-draft o-draft-child !public",
        ),
        (Act::Publicize, "m-team", "m-team m-team-child", HIDDEN),
        (Act::Publicize, "o-team", HIDDEN, "o-team o-team-child"),
        (
            Act::Publicize,
            "public",
            "public m-team m-team-child",
            "public o-team o-team-child",
        ),
    ];
    let mut wrong = Mismatches::default();
    for s in [app_role(&pool).await, predicate_only(&pool).await] {
        for (act, root, members, others) in cases {
            for (r, want) in [(&member, members), (&other, others)] {
                let case = format!("{} / {act:?} from {root} / {}", s.state, r.who);
                let asked = rows.id(root);
                let args = json!({"selection": {"root": asked}, "dry_run": true});
                let body = act.body(args, r.team);
                for via in [Via::Mcp, Via::Http] {
                    let surface = format!("{via:?}");
                    let (plan, got) = match act.run(&s, via, &r.token, &body).await {
                        Answer::Served(v) => {
                            assert_eq!(v["dry_run"], true, "{case}: {v}");
                            let mut got = rows.named(&v["plan"]["claims"], "claim_id");
                            let edge = rows.named(&v["plan"]["boundaries"], "claim_id");
                            got.extend(edge.iter().map(|n| format!("!{n}")));
                            (v, got)
                        }
                        Answer::NotFound(m) => (json!(m), BTreeSet::from([HIDDEN.to_string()])),
                        Answer::Refused(m) => panic!("{case}: {surface}: {m}"),
                    };
                    let want = if want == HIDDEN {
                        BTreeSet::from([HIDDEN.to_string()])
                    } else {
                        names(want)
                    };
                    wrong.compare(&case, &surface, &got, &want);
                    // The caller reads its home group and its team.
                    for (id, group) in &rows.private {
                        if *id != asked
                            && ![r.home, r.team].contains(group)
                            && plan.to_string().contains(&id.to_string())
                        {
                            let name = &rows.names[&id.to_string()];
                            wrong.0.push(format!("{case}: {surface}: names {name}"));
                        }
                    }
                }
            }
        }
    }
    wrong.finish();
}

/// The acts themselves. One world per surface, alike but for its ids: the
/// owner shares two drafts with the team, publishes one, and takes both back,
/// each step through that world's own surface. After every step a teammate and
/// a non-member read both worlds through both surfaces. Before every step the
/// non-member tries it on that surface: refused as for an id that names
/// nothing when it cannot read the claim, and nothing moves.
#[sqlx::test(migrations = "../../migrations")]
async fn an_act_changes_what_each_reader_gets_alike_on_both_surfaces(pool: PgPool) {
    let owner = reader(&pool, "owner").await;
    let other = reader(&pool, "non-member").await;
    let (mate, _) = fixture::seed_human_operator(&pool, "parity-teammate").await;
    fixture::verb_team_group_add(&pool, owner.team, mate, "reader").await;
    let mate = token_for(mate);
    let mut rows = Rows::new(&pool, owner.id);
    let worlds = [(Via::Mcp, "mcp"), (Via::Http, "http")];
    for (_, w) in worlds {
        rows.claim(&format!("{w}-anchor"), None).await;
        for draft in ["kept", "published"] {
            let name = format!("{w}-{draft}");
            rows.claim(&name, Some(owner.home)).await;
            rows.edge(&format!("{w}-anchor"), &name, "supports").await;
        }
    }
    let s = app_role(&pool).await;

    // (act, claim, its audience after, may the non-member read it before)
    let team = ("group", owner.team);
    let steps = [
        (Act::Share, "kept", team, false),
        (Act::Share, "published", team, false),
        (Act::Publicize, "published", ("public", owner.team), false),
        (Act::NarrowToGroup, "published", team, true),
        (Act::NarrowToPrivate, "kept", ("group", owner.home), false),
    ];
    let mut audience: HashMap<&str, (&str, Uuid)> = HashMap::from([
        ("kept", ("group", owner.home)),
        ("published", ("group", owner.home)),
    ]);
    let mut wrong = Mismatches::default();
    for (n, (act, claim, after, readable)) in steps.into_iter().enumerate() {
        for (via, w) in worlds {
            let case = format!("step {n} {act:?} {claim} via {via:?}");
            let name = format!("{w}-{claim}");
            let id = rows.id(&name);
            let on = |id: Uuid| {
                let args = match act {
                    Act::Share | Act::Publicize => json!({"claim_ids": [id], "dry_run": false}),
                    _ => json!({"claim_ids": [id]}),
                };
                act.body(args, owner.team)
            };

            let before = rows.tenancy(&name).await;
            let tried = act.run(&s, via, &other.token, &on(id)).await;
            match (tried, readable) {
                (Answer::NotFound(m), false) => {
                    let missing = Uuid::new_v4();
                    let Answer::NotFound(as_missing) =
                        act.run(&s, via, &other.token, &on(missing)).await
                    else {
                        panic!("{case}: an id that names nothing is not found");
                    };
                    let hide = |m: String, id: Uuid| m.replace(&id.to_string(), "<id>");
                    assert_eq!(hide(m, id), hide(as_missing, missing), "{case}");
                }
                (Answer::Refused(_), true) => {}
                (Answer::Served(v), _) => panic!("{case}: the non-member acted: {v}"),
                (Answer::NotFound(m) | Answer::Refused(m), _) => panic!("{case}: {m}"),
            }
            assert_eq!(rows.tenancy(&name).await, before, "{case}: moved");

            let done = match act.run(&s, via, &owner.token, &on(id)).await {
                Answer::Served(v) => v,
                Answer::NotFound(m) | Answer::Refused(m) => panic!("{case}: {m}"),
            };
            let outcome = match act {
                Act::Share => "shared",
                Act::Publicize => "publicized",
                Act::NarrowToPrivate | Act::NarrowToGroup => "narrowed",
            };
            let moved: Vec<(String, &Value)> = list(&done["results"])
                .map(|r| (rows.name(&r["claim_id"]), &r["outcome"]))
                .collect();
            assert_eq!(moved, [(name.clone(), &json!(outcome))], "{case}: {done}");
            let (visibility, group) = rows.tenancy(&name).await;
            assert_eq!((visibility.as_str(), group), after, "{case}");
        }
        audience.insert(claim, after);

        for (who, token, home, in_team) in [
            ("owner", &owner.token, Some(owner.home), true),
            ("teammate", &mate, None, true),
            ("non-member", &other.token, Some(other.home), false),
        ] {
            for (_, w) in worlds {
                let sees = |claim: &str| {
                    let (visibility, group) = audience[claim];
                    visibility == "public"
                        || (in_team && group == owner.team)
                        || home == Some(group)
                };
                let case = |read: Read| format!("after step {n} / {read:?} of {w} / {who}");
                let edges: Names = ["kept", "published"]
                    .into_iter()
                    .filter(|c| sees(c))
                    .map(|c| format!("{w}-anchor>{w}-{c}"))
                    .collect();
                let mut reads = vec![(Read::Neighborhood, format!("{w}-anchor"), edges)];
                for c in ["kept", "published"] {
                    let name = format!("{w}-{c}");
                    let up = format!("{name} {w}-anchor {w}-anchor>{name}");
                    let want = if sees(c) { names(&up) } else { Names::new() };
                    reads.push((Read::Chain, name, want));
                }
                for (read, asked, want) in reads {
                    let answers = read.both(&s, token, &rows, rows.id(&asked)).await;
                    for (surface, (_, got)) in ["MCP", "HTTP"].into_iter().zip(answers) {
                        wrong.compare(&case(read), surface, &got, &want);
                    }
                }
            }
        }
    }
    wrong.finish();
}

/// A narrow answers with the saved revisions it left with a wider audience.
/// Each caller takes a claim back from its team: the revision still in that
/// team and the public one are named, the one in a group the caller cannot
/// read is not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_narrow_names_the_same_revisions_left_behind_on_both_surfaces(pool: PgPool) {
    let member = reader(&pool, "member").await;
    let other = reader(&pool, "non-member").await;
    let mut wrong = Mismatches::default();
    for s in [app_role(&pool).await, predicate_only(&pool).await] {
        for (r, unreadable) in [(&member, other.team), (&other, member.team)] {
            for via in [Via::Mcp, Via::Http] {
                let mut rows = Rows::new(&pool, r.id);
                rows.claim("taken-back", Some(r.team)).await;
                for (old, group) in [
                    ("old-in-team", Some(r.team)),
                    ("old-public", None),
                    ("old-unreadable", Some(unreadable)),
                ] {
                    rows.claim(old, group).await;
                    sqlx::query("UPDATE claims SET supersedes = $2 WHERE id = $1")
                        .bind(rows.id(old))
                        .bind(rows.id("taken-back"))
                        .execute(&pool)
                        .await
                        .expect("a saved revision");
                }
                rows.assert_seeded().await;

                let case = format!("{} / revisions left behind / {}", s.state, r.who);
                let act = Act::NarrowToPrivate;
                let body = act.body(json!({"claim_ids": [rows.id("taken-back")]}), r.team);
                let done = act.run(&s, via, &r.token, &body).await.rows(&case);
                let got = list(&done["revisions_left_behind"])
                    .map(|id| rows.name(id))
                    .collect();
                let want = names("old-in-team old-public");
                wrong.compare(&case, &format!("{via:?}"), &got, &want);
                let moved = ("group".to_string(), r.home);
                assert_eq!(rows.tenancy("taken-back").await, moved, "{case}");
            }
        }
    }
    wrong.finish();
}

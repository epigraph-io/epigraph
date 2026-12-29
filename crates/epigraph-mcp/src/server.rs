#![allow(clippy::doc_markdown)]
#![allow(clippy::wildcard_imports)]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use http::request::Parts;
use rmcp::handler::server::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::*;
use rmcp::{tool, tool_router, ServerHandler};
use sqlx::PgPool;
use tokio::sync::Mutex;

use crate::embed::McpEmbedder;
use crate::errors::McpError;
use crate::tools;
use crate::types::*;

use epigraph_crypto::AgentSigner;

/// How long a successful `OPERATED_BY` auth-lineage write short-circuits the
/// next one for the same principal ([`EpiGraphMcpFull::record_auth_lineage`]).
///
/// The trade: within one TTL a principal's tool calls cost no lineage round
/// trip (the memo exists because rmcp 3.x builds a server per stateless
/// request); past it, the next call re-runs the idempotent upsert, so a lineage
/// edge retracted or deleted after a success comes back within one TTL of the
/// principal's next call rather than at the next process restart. Five
/// minutes is one upsert per active principal per process per five minutes.
pub const DEFAULT_AUTH_LINEAGE_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// The query embedder of one embedding space other than the default, with the
/// identity of the model it runs (backlog e54da21d).
///
/// `space`, `model` and `weights_hash` are what the PROVIDER was started with
/// and checked, not what the registry says. [`EpiGraphMcpFull::space_embedder`]
/// compares them with the registry row on every use, so a provider bound to
/// another space's model is refused rather than searched with: two models of
/// one dimension would otherwise give a plausible, wrong ranking.
#[derive(Clone)]
pub struct SpaceEmbedder {
    /// The registered name of the space the provider is bound to.
    pub space: String,
    /// The model the provider runs, as `embedding_spaces.model` spells it.
    pub model: String,
    /// The hash of the weights it loaded; `None` for an API model.
    pub weights_hash: Option<String>,
    pub service: Arc<dyn epigraph_embeddings::service::EmbeddingService>,
}

#[derive(Clone)]
pub struct EpiGraphMcpFull {
    pub(crate) tool_router: ToolRouter<Self>,
    /// The context the tenancy entry points run in (backlog 30133ca8):
    /// the plain `pool`, the `ScopedPool` (`scoped`), the privileged-pool
    /// declaration (`privileged_pool`), the detached `background` tasks, the
    /// `signer`, the identity key and the process's own agent id cell. Those
    /// fields' docs, and the methods `read_as`, `write_identity`,
    /// `admin_borrowed_server_identity`, `signer_agent_id` and `agent_id`, moved
    /// to `epigraph_service::Ctx` verbatim; this server's methods of the same
    /// names delegate to it and answer in its own error type.
    ///
    /// Private to this module and reached by the tools through [`Deref`]
    /// (`server.pool`, `server.scoped`, `server.signer` read the context's
    /// fields), so no tool call site changed. There is no `DerefMut`: only this
    /// module's builders change the context. `None` for `scoped` still means
    /// the write path AND the read path fail closed (`Ctx`'s doc).
    ///
    /// [`Deref`]: std::ops::Deref
    ctx: epigraph_service::Ctx,
    pub(crate) embedder: Arc<McpEmbedder>,
    /// The query embedders of the spaces other than the default, by registered
    /// space name (backlog e54da21d). Empty unless
    /// [`Self::with_space_embedder`] is called: a reader asked for a space
    /// missing here is refused, never answered from `embedder`'s space.
    pub(crate) space_embedders: Arc<HashMap<String, SpaceEmbedder>>,
    pub(crate) read_only: bool,
    /// The federation gateway's routing table over downstream extension MCPs.
    /// Built once in `main` (from `EPIGRAPH_MCP_EXTENSIONS`) and injected into
    /// both transport paths. When no extensions are configured this is an empty
    /// registry ([`crate::federation::SharedFederation::empty`]) and the server
    /// behaves exactly as it did pre-federation. The plain `new`/`new_shared`
    /// constructors default to empty, so their ~30 callers keep their
    /// signature; `main` and any caller that has a registry use
    /// `new_with_federation`/`new_shared_with_federation`.
    ///
    /// Shared behind an `RwLock` so `main`'s reconnect timer can revive an
    /// extension that was unreachable at boot without restarting the process.
    pub(crate) federation: crate::federation::SharedFederation,
    /// Whether this server's signer identity was DECLARED by the operator
    /// (`--agent-key` / `--agent-model`) rather than freshly generated per
    /// process (`main::select_signer` rung 4).
    ///
    /// Read by [`crate::tools::workflow_authority`], which refuses every
    /// workflow mutation from a server whose agent is a throwaway: with a
    /// per-process random keypair the server's agent UUID authored nothing
    /// and no rule can name it. Claim control no longer reads it (ownership
    /// P1): `require_owner_or_admin` asks the claim's owner group, and a
    /// throwaway agent belongs only to its own fresh personal group.
    ///
    /// Defaults to `true` (the strict, pre-existing behavior) in every
    /// constructor; `main` opts out via
    /// [`Self::with_generated_signer_identity`] on rung 4. Defaulting strict
    /// means no embedding caller can widen the gate by omission.
    pub(crate) signer_identity_declared: bool,
    /// Memo of auth-lineage principals already linked via an `OPERATED_BY`
    /// edge, each with the [`Instant`](std::time::Instant) its edge write last
    /// succeeded, so `call_tool` writes that edge at most once per distinct
    /// `auth.agent_id` per [`Self::auth_lineage_ttl`] (a fast in-memory
    /// short-circuit; the DB `create_if_not_exists` is the actual dedup
    /// authority). Empty at boot.
    ///
    /// Per PROCESS on the HTTP listener: [`SessionFactory::session`] shares it
    /// with every session, because rmcp 3.x runs the factory once per REQUEST
    /// on the stateless 2026-07-28 path, where a per-session memo would be
    /// empty on every call. A principal is inserted only after its edge
    /// write succeeds, so a failed write is retried on the next call. An
    /// entry older than the TTL is a miss, so an edge retracted or deleted
    /// after a success (by any process: the HTTP route, the admin cascade,
    /// another MCP server) is rewritten by the first call after the entry
    /// expires, not left missing until this process restarts.
    pub(crate) seen_auth_lineage: Arc<Mutex<HashMap<uuid::Uuid, std::time::Instant>>>,
    /// The document walks the ingest tools have in flight, waited for and
    /// queued alike: at most a quarter of the pool in all, and one per author,
    /// as over HTTP. A walk keeps a connection to its commit and while it waits
    /// for another ingest's locks, so without this ten of them leave none for
    /// any other call. Past either limit an ingest is refused, to be sent
    /// again. Every session's clone shares it.
    pub(crate) ingest_walks: epigraph_service::ingest_walks::IngestWalks,
    /// How long a [`Self::seen_auth_lineage`] entry short-circuits the
    /// `OPERATED_BY` write: [`DEFAULT_AUTH_LINEAGE_TTL`] unless a test sets it
    /// with [`Self::with_auth_lineage_ttl`]. It bounds how long a retracted or
    /// deleted lineage edge stays missing while its principal keeps calling.
    pub(crate) auth_lineage_ttl: std::time::Duration,
    /// Whether an HTTP request whose token carries NO elevation claim may
    /// still resolve ELEVATED through a CONNECTOR-mode session on its refresh
    /// family (elevation plan EL-6, the MCP `sudo` path).
    ///
    /// OFF by default in every constructor, and off unless `main` is told
    /// otherwise (`EPIGRAPH_MCP_CONNECTOR_ELEVATION=on`). Operator ruling: the
    /// connector family scope (plan EQ-7) is unruled and unmeasured (M-E2:
    /// one refresh family may span every chat of a connector install), so
    /// only the CLI elevate path (a token carrying `elv`) elevates until it
    /// is. Off, a token without `elv` resolves the plain scoped viewer with no
    /// liveness round trip at all.
    pub(crate) connector_elevation: bool,
    /// Whether an HTTP request may carry a DELEGATED run token (a token with
    /// `dlg`): admitted by `call_tool`'s dispatch check
    /// (`tools::viewer::admit_delegated_call`) only while its delegation is
    /// live, refused by every federated tool whatever this says. OFF in every constructor; `main` sets it from
    /// `EPIGRAPH_RUN_TOKENS` at boot ([`Self::with_run_tokens`]).
    pub(crate) run_tokens: epigraph_db::RunTokens,
    /// The admin-scope switch (migration 128) as this process reads it,
    /// behind a short cache (elevation plan EL-10); shared by every session
    /// the factory clones. [`Self::admin_scope_posture`].
    pub(crate) admin_scope_arming: Arc<epigraph_db::AdminScopeArmingCache>,
    /// The deployment's public origin (the API's `EPIGRAPH_PUBLIC_BASE_URL`).
    /// Two readers: the URL `sudo` returns for the elevation ceremony page
    /// (elevation plan EL-11), and the base `export_provenance_prov_o` mints
    /// its record IRIs under (`<base>/r/<kind>/<uuid>`). `None` in every
    /// constructor and unless `main` reads it: with none, both refuse (they
    /// cannot name a page or a record).
    pub(crate) public_base_url: Option<String>,
    /// What a textless BBA write aimed at a compound does
    /// (`EPIGRAPH_COMPOUND_WRITE_GUARD`, `epigraph_engine::compound_write_guard`):
    /// `submit_ds_evidence` reads it. Every constructor takes the mode this
    /// process read at startup (`belief_modes::current`), the value `/health`
    /// and `system_stats` report, so no boot step can forget to set it;
    /// [`Self::with_compound_write_guard`] overrides it (tests).
    pub(crate) compound_write_guard: epigraph_engine::belief_modes::CompoundWriteGuard,
    /// What a `contradicts` / `refutes` edge onto an undecomposed target whose
    /// text screens compound does (`EPIGRAPH_CONTRADICT_COMPOUND_GUARD`,
    /// `epigraph_engine::contradiction_guard`): `link_epistemic` reads it.
    /// Every constructor takes the mode this process read at startup, the
    /// value `/health` and `system_stats` report;
    /// [`Self::with_contradict_compound_guard`] overrides it (tests).
    pub(crate) contradict_compound_guard: epigraph_engine::belief_modes::ContradictCompoundGuard,
}

/// The tools read the context's fields (`server.pool`, `server.scoped`,
/// `server.signer`, `server.background`, `server.privileged_pool`) through this,
/// as they read them when they were this struct's own fields. Read-only: there
/// is no `DerefMut`, so only this module's builders change the context.
impl std::ops::Deref for EpiGraphMcpFull {
    type Target = epigraph_service::Ctx;

    fn deref(&self) -> &epigraph_service::Ctx {
        &self.ctx
    }
}

/// The service crate's write helpers (`begin_author_stamped_tx`,
/// `begin_author_stamped_tx_for`, `resolve_claim_visibility`, re-exported from
/// `crate::claim_helper`) take any host that lends its `Ctx` and answers a
/// `ServiceError` in its own error type: this server, with
/// [`crate::errors::from_service`].
impl epigraph_service::ServiceHost for EpiGraphMcpFull {
    type Error = McpError;

    fn ctx(&self) -> &epigraph_service::Ctx {
        &self.ctx
    }

    fn service_error(e: epigraph_service::ServiceError) -> McpError {
        crate::errors::from_service(e)
    }
}

impl EpiGraphMcpFull {
    /// The server's own `agents.id`, for callers outside this crate's `crate::`
    /// visibility — specifically `main.rs`, which needs it to build the
    /// `--allow-unauthenticated-http` principal before the router is layered.
    ///
    /// # Errors
    ///
    /// Propagates whatever [`Self::agent_id`] returns.
    pub async fn server_agent_id(&self) -> Result<uuid::Uuid, McpError> {
        self.agent_id().await
    }

    /// The agent a write on this request authors and stamps as (batch H-b, D1):
    /// `epigraph_service::Ctx::write_identity`, whose doc carries the decision,
    /// answered in this server's error type (backlog 30133ca8 moved it).
    ///
    /// * `Some(auth)` (the HTTP listener): the caller, `auth.agent_id`. A token
    ///   with no agent principal is refused, as `request_viewer` refuses it. A
    ///   principal-less caller (`auth::is_principal_less`, the
    ///   `--allow-unauthenticated-http` context) is the zero-membership reader,
    ///   and every write from it is refused, whatever scopes it carries.
    /// * `None` (stdio, and the operator CLIs that drive the tool functions
    ///   directly): this server's own agent, exactly as before batch H-b.
    ///
    /// Over HTTP `viewer` MUST name the same principal as `auth`, or the write
    /// is refused. See [`crate::write_identity`] for the decision and the
    /// ratchet.
    ///
    /// # Errors
    ///
    /// An MCP invalid-request error for a token with no agent principal, an
    /// internal error when `viewer`'s principal is not the token's, and
    /// whatever [`Self::agent_id`] returns on stdio.
    pub async fn write_identity(
        &self,
        auth: Option<&epigraph_auth::AuthContext>,
        viewer: &epigraph_db::visibility::Viewer,
    ) -> Result<crate::write_identity::WriteIdentity, McpError> {
        self.ctx
            .write_identity(auth, viewer)
            .await
            .map_err(crate::errors::from_service)
    }

    /// The ONE way an authenticated caller acts under this server's own
    /// agent's stamp (batch OA1 on top of batch H-b):
    /// `epigraph_service::Ctx::admin_borrowed_server_identity`, whose doc
    /// carries the rule, answered in this server's error type.
    ///
    /// `pub(crate)`, and its only caller is `tools::supersede::begin_claim_act`;
    /// the ratchet in `tests/write_identity_ratchet.rs` pins that.
    ///
    /// # Errors
    ///
    /// An MCP invalid-request error when `auth` does not carry `claims:admin`,
    /// names no agent principal, or its client record grants no live
    /// `claims:admin` to that principal (`ADM02`); an internal error when the
    /// grant cannot be read; and whatever [`Self::agent_id`] returns.
    pub(crate) async fn admin_borrowed_server_identity(
        &self,
        auth: &epigraph_auth::AuthContext,
        conn: &mut sqlx::PgConnection,
    ) -> Result<crate::write_identity::WriteIdentity, McpError> {
        self.ctx
            .admin_borrowed_server_identity(auth, conn)
            .await
            .map_err(crate::errors::from_service)
    }

    /// The agent whose key SIGNS this server's digests: the server's own agent,
    /// whatever the author (`epigraph_service::Ctx::signer_agent_id`).
    ///
    /// Named apart from [`Self::write_identity`] because the two are different
    /// facts once an authenticated caller authors a row: `claims.signer_id` and
    /// `evidence.signer_id` record this agent.
    ///
    /// # Errors
    ///
    /// Propagates whatever [`Self::agent_id`] returns.
    pub async fn signer_agent_id(&self) -> Result<uuid::Uuid, McpError> {
        self.ctx
            .signer_agent_id()
            .await
            .map_err(crate::errors::from_service)
    }

    /// The key this server attests the edges it INSERTS with (rulings R-49,
    /// R-50): its signer, recorded as `edges.signer_id` =
    /// [`Self::signer_agent_id`]. The signer is never the edge's author: an
    /// edge's author is its source claim's (`backfill_factors::EDGE_QUERY`;
    /// the operator's `EDGE_WRITER_SQL` reads the source claim's origin
    /// author).
    ///
    /// # Errors
    ///
    /// Propagates whatever [`Self::signer_agent_id`] returns.
    pub async fn edge_signing_key(
        &self,
    ) -> Result<epigraph_db::repos::EdgeSigningKey<'_>, McpError> {
        Ok(epigraph_db::repos::EdgeSigningKey {
            signer: &self.signer,
            signer_id: self.signer_agent_id().await?,
        })
    }
}

/// Builds the per-session servers of ONE HTTP listener, all sharing ONE
/// resolution of the server's own `agents.id`.
///
/// # Why this exists (backlog F1, `da432f25`)
///
/// rmcp's streamable-HTTP transport calls its factory closure once per SESSION
/// (and, since rmcp 3.x, once per REQUEST on the stateless 2026-07-28 path,
/// which makes the sharing below matter more), and `main` used to build each session's server with
/// [`EpiGraphMcpFull::new_shared_with_federation`], which gives every server a
/// fresh, EMPTY `agent_db_id` cell. So [`EpiGraphMcpFull::agent_id`]'s
/// resolution — which ends in PR-09's `ensure_personal_group` call on the
/// UNSTAMPED pool — ran once per session, not once per process. On the old
/// migration-077 function that call is `ON CONFLICT … DO UPDATE SET revoked_at
/// = NULL, role = 'admin'`, so every new HTTP session re-opened any revocation
/// an operator had made of the server agent's personal membership. MEASURED on
/// the real binary as `epigraph_app` (`scripts/e2e/probe-unit-e.sh`,
/// PERSONAL-REVOKED fresh-session arm): `personal:admin(revoked)` came back
/// `(live)` and the first `ingest_document_inline` of the new session committed
/// +4 claims under it.
///
/// # The choice: resolve once per process, rather than discriminate per session
///
/// The alternative the backlog names is to apply the
/// `system_agent_write_authority` discriminator (a stamped read of the agent's
/// own rows) inside `agent_id()` on every session. That keeps one provisioning
/// attempt per session and makes each one safe. Sharing the cell removes the
/// attempts instead: the per-session servers are clones of one template, and
/// `EpiGraphMcpFull` is `Clone` over `Arc`s, so the clone SHARES `agent_db_id`.
/// MEASURED (`pg_stat_user_functions.calls` for `epigraph_ensure_personal_group`,
/// real binary as `epigraph_app`, `--allow-unauthenticated-http`, boot plus three
/// sequential sessions each calling one tool): 4 calls with a fresh cell per
/// session (the boot probe plus one per session), 1 call with the shared cell. A per-session write on what is, for every tool, a read
/// path is the thing removed. The one remaining per-process call cannot revive
/// a revocation made before the process started either: since migration 105
/// the provisioning function refuses a revoked row instead of restoring it.
///
/// # What is shared besides the cell
///
/// `seen_auth_lineage`, the `OPERATED_BY` memo, is shared too. It used to be
/// reset per session, which on rmcp 2.x meant one edge round trip per
/// principal per session. rmcp 3.x builds a fresh server for EVERY stateless
/// 2026-07-28 request, so a per-session memo would be empty on every call and
/// each tool call would first await the signer lookup, a pool connection and
/// the `OPERATED_BY` upsert. Shared, that happens once per principal per
/// process per [`DEFAULT_AUTH_LINEAGE_TTL`]: an entry expires, so an edge
/// retracted or deleted after a success is rewritten within one TTL of the
/// principal's next call instead of staying missing until a restart.
/// Everything else a session server holds is either immutable configuration
/// or an `Arc` the old constructor already shared (`signer`, `embedder`,
/// `federation`, the `ScopedPool`).
///
/// # A cost, stated
///
/// `agent_id()` holds the cell's mutex across its database awaits. Sharing the
/// cell means that, until the FIRST resolution succeeds, concurrent sessions
/// queue on one mutex rather than each resolving on its own. After it succeeds
/// the lock is a cache read. `auth::UnauthenticatedPrincipal`'s cooldown already
/// bounds the unauthenticated listener's retry rate during an outage.
#[derive(Clone)]
pub struct SessionFactory {
    template: EpiGraphMcpFull,
}

/// [`EpiGraphMcpFull::ingest_walks`] for `pool`.
fn ingest_walks_for(pool: &PgPool) -> epigraph_service::ingest_walks::IngestWalks {
    use epigraph_service::ingest_walks::{ingest_walk_limit, IngestWalks};
    IngestWalks::new(ingest_walk_limit(pool.options().get_max_connections()))
}

impl SessionFactory {
    /// Wrap a fully configured server (scoped pool, signer-identity flag and
    /// policy gate already applied) as the template every session clones.
    #[must_use]
    pub fn new(template: EpiGraphMcpFull) -> Self {
        Self { template }
    }

    /// A server for one new session (or, on rmcp 3.x's stateless 2026-07-28
    /// path, one request): a clone of the template that SHARES its
    /// `agent_db_id` cell and its `OPERATED_BY` memo.
    #[must_use]
    pub fn session(&self) -> EpiGraphMcpFull {
        self.template.clone()
    }
}

/// Lets `auth::UnauthenticatedPrincipal` re-attempt the resolution on a later
/// request instead of treating a boot-time failure as final.
///
/// No caching is added here because [`EpiGraphMcpFull::agent_id`] already has the
/// right semantics: it writes `agent_db_id` only in the success arm, so a failed
/// attempt leaves the cell empty and the next call tries again, while a
/// successful one costs a mutex lock thereafter.
#[async_trait::async_trait]
impl crate::auth::ServerPrincipalSource for EpiGraphMcpFull {
    async fn resolve_server_agent_id(&self) -> Result<uuid::Uuid, String> {
        self.agent_id().await.map_err(|e| format!("{e:?}"))
    }
}

impl EpiGraphMcpFull {
    /// Ensure agent exists in DB, return cached ID:
    /// `epigraph_service::Ctx::agent_id` (backlog 30133ca8 moved it verbatim,
    /// with its doc), answered in this server's error type.
    ///
    /// It calls `AgentRepository::ensure_personal_group` on both branches
    /// (PR-09), once per PROCESS: the resolved id is cached in the context's
    /// cell, which every clone of this server shares (`SessionFactory`).
    pub(crate) async fn agent_id(&self) -> Result<uuid::Uuid, McpError> {
        self.ctx
            .agent_id()
            .await
            .map_err(crate::errors::from_service)
    }

    /// Emit a durable `tool.invoked` event for an MCP dispatch, attributed to
    /// the CALLER (backlog 8c4908d6).
    ///
    /// Called from `ServerHandler::call_tool` for every tool invocation
    /// (closes #61's tool.invoked requirement). Public so integration
    /// tests can exercise the same wiring without having to synthesize a
    /// full `rmcp::service::RequestContext`.
    ///
    /// The actor is who the call ran as: on HTTP the request's
    /// `AuthContext.agent_id` (NULL when the context names no agent, or when
    /// no auth layer attached one), on stdio this server's own agent (the
    /// process boundary is the trust gate, and this agent authors its
    /// writes). It used to be the server's agent on every transport, so an
    /// HTTP call was attributed to the gateway rather than to the caller its
    /// writes are authored by. The payload names the transport and, for a
    /// token-bearing HTTP caller, its OAuth `client_id`. Because that names a
    /// person's activity, `EventRepository::list` (MCP `list_events`,
    /// `GET /api/v1/events`) returns a `tool.invoked` row only to the agent
    /// it names as actor, or to a maintenance viewer
    /// (`EventRepository::ACTOR_PRIVATE_EVENT_TYPES`). Not the token's `jti`:
    /// the token identifiers go to `security_events`.
    ///
    /// Awaited before dispatch (one INSERT on the raw pool per call), and
    /// best-effort: a failed publish is logged, never returned, and never
    /// stops the dispatch.
    pub async fn emit_tool_invoked(&self, tool_name: &str, caller: ToolCaller<'_>) {
        let (actor_id, transport, client_id) = match caller {
            ToolCaller::Stdio => {
                let actor = match self.agent_id().await {
                    Ok(id) => Some(id),
                    Err(e) => {
                        tracing::warn!(
                            tool = tool_name,
                            error = ?e,
                            "tool.invoked: could not resolve MCP agent_id; recording event \
                             with NULL actor"
                        );
                        None
                    }
                };
                (actor, "stdio", None)
            }
            ToolCaller::Http(auth) => (
                auth.and_then(|a| a.agent_id),
                "http",
                auth.filter(|a| !crate::auth::is_principal_less(a))
                    .map(|a| a.client_id),
            ),
        };

        epigraph_db::WriteRecord::record_call(
            &self.pool,
            &epigraph_db::CallRecord {
                tool: tool_name,
                transport,
                read_only: self.read_only,
                actor_id,
                client_id,
            },
        )
        .await;
    }

    /// Record an `OPERATED_BY` auth-lineage edge from THIS MCP agent to the
    /// principal a caller authenticated as:
    ///   `mcp_agent --OPERATED_BY--> principal`   (prov:actedOnBehalfOf)
    ///
    /// Called from `call_tool` once the caller's `AuthContext.agent_id` is known
    /// (HTTP path only; `None`/stdio -> no call). Factored out of `call_tool`,
    /// and made `pub`, so integration tests can exercise this wiring **without
    /// synthesizing a full `rmcp::service::RequestContext`** (mirrors
    /// [`emit_tool_invoked`](Self::emit_tool_invoked)).
    ///
    /// Semantics:
    /// - `principal == None` -> no-op (nothing to attribute).
    /// - Memoized via `seen_auth_lineage` (per process on the HTTP listener, see
    ///   its field doc): a principal linked less than `auth_lineage_ttl` ago
    ///   short-circuits before touching the DB; an older entry is a miss, so
    ///   an edge retracted or deleted since is re-asserted. The DB
    ///   `create_if_not_exists` is the dedup authority; the memo is only a
    ///   fast in-memory guard. That dedup is check-then-insert with no lock
    ///   and no unique index on the triple, so it is not exactly-once: two
    ///   calls that both miss the memo while NO in-force edge exists (a
    ///   process's first call per principal, or the first calls after an
    ///   entry expires following a retraction) can each insert one. The
    ///   result is two in-force rows for the same pair: an edge listing shows
    ///   both, and the operator-link shared-signer checks are unaffected
    ///   because they count distinct principals. While the edge is in force
    ///   an expired entry costs a probe, never a second row.
    /// - **Best-effort**: any failure (e.g. a stale `principal` that no longer
    ///   exists, which trips the `validate_edge_reference` existence trigger) is
    ///   logged at WARN and swallowed. The caller's tool result is NEVER affected.
    ///
    /// `OPERATED_BY` is an agent→agent relationship in the edge vocabulary
    /// (`epigraph_core::edge::relationships::OPERATED_BY`, also in the HTTP
    /// `VALID_RELATIONSHIPS` allow-list); `create_if_not_exists` asks
    /// the relation registry, which admits it between two agents and nothing
    /// else, so the write is accepted whenever both agent rows exist.
    pub async fn record_auth_lineage(&self, principal: Option<uuid::Uuid>) {
        let Some(principal) = principal else {
            return;
        };
        // Fast in-memory short-circuit (lock released before any await on the DB).
        // Only a FRESH entry counts: past the TTL the edge may have been
        // retracted or deleted, so the write (a no-op when it is in force) runs.
        let ttl = self.auth_lineage_ttl;
        let already_seen = {
            self.seen_auth_lineage
                .lock()
                .await
                .get(&principal)
                .is_some_and(|linked_at| linked_at.elapsed() < ttl)
        };
        if already_seen {
            return;
        }

        let mcp_agent = match self.agent_id().await {
            Ok(id) => id,
            Err(e) => {
                tracing::warn!(
                    principal = %principal,
                    error = ?e,
                    "could not resolve MCP agent_id for auth-lineage edge; skipping"
                );
                return;
            }
        };

        // A world-owned structural edge (both endpoints agents): attested at
        // INSERT by the server's key (R-50), the only point it can be signed.
        // Best-effort, like `create_perspective`'s PERSPECTIVE_OF: without a
        // key the edge is written UNSIGNED, as before R-50, and said so.
        let edge_key = match self.edge_signing_key().await {
            Ok(k) => Some(k),
            Err(e) => {
                tracing::warn!(
                    principal = %principal,
                    error = ?e,
                    "auth-lineage edge: the server's signing key is unavailable; \
                     writing the edge UNSIGNED"
                );
                None
            }
        };
        let mut conn = match self.pool.acquire().await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = ?e, "auth-lineage edge: no connection; skipping");
                return;
            }
        };
        match epigraph_db::EdgeRepository::create_if_not_exists_signed_conn(
            &mut conn,
            edge_key,
            mcp_agent,
            "agent",
            principal,
            "agent",
            epigraph_core::edge::relationships::OPERATED_BY,
            None,
            None,
            None,
        )
        .await
        {
            Ok(_) => {
                let mut memo = self.seen_auth_lineage.lock().await;
                // Drop expired entries so the memo stays bounded by the
                // principals seen within one TTL, not every principal ever.
                memo.retain(|_, linked_at| linked_at.elapsed() < ttl);
                memo.insert(principal, std::time::Instant::now());
            }
            Err(e) => {
                tracing::warn!(
                    mcp_agent = %mcp_agent,
                    principal = %principal,
                    error = ?e,
                    "failed to write OPERATED_BY auth-lineage edge; \
                     continuing (tool result unaffected)"
                );
            }
        }
    }

    /// Return a JSON array of all registered MCP tools (name, description, schema).
    ///
    /// This is a static operation: no database access required. The REST
    /// discovery endpoint serves a checked-in copy of this list
    /// (`epigraph_service::catalog::mcp_tools`).
    #[must_use]
    pub fn all_tools_json() -> serde_json::Value {
        let tools = Self::static_tools();
        serde_json::to_value(tools).unwrap_or(serde_json::Value::Array(vec![]))
    }

    /// Every kernel tool the static router registers, unfiltered.
    #[must_use]
    pub fn static_tools() -> Vec<rmcp::model::Tool> {
        Self::tool_router().list_all()
    }

    /// The name of every kernel tool: the names no federated extension may
    /// export (backlog 351d3def). `FederationRegistry::build` reserves them, so a
    /// clash fails the gateway's boot instead of listing the name twice and
    /// routing it only to the kernel.
    ///
    /// Taken from [`static_tools`](Self::static_tools), the full router, rather
    /// than any one server's: a read-only server's router has the same names.
    #[must_use]
    pub fn kernel_tool_names() -> HashSet<String> {
        Self::static_tools()
            .into_iter()
            .map(|t| t.name.into_owned())
            .collect()
    }

    /// Look up the required scope for `tool_name` and verify the
    /// caller has it. Returns `Err` with a JSON-RPC-style error if:
    /// - no `AuthContext` is attached (token validation never ran or
    ///   middleware was bypassed), or
    /// - the tool is not in `scope_map::SCOPE_MAP` (deny by default), or
    /// - the caller's token is missing the required scope.
    pub fn enforce_tool_scope(
        auth: Option<&epigraph_auth::AuthContext>,
        tool_name: &str,
    ) -> Result<(), McpError> {
        let Some(auth) = auth else {
            return Err(crate::errors::denied(
                "Unauthorized: no auth context (Bearer token required)",
            ));
        };
        let Some(required) = crate::scope_map::required_scope(tool_name) else {
            return Err(crate::errors::denied(format!(
                "Forbidden: tool '{tool_name}' is not authorized (no scope mapping)"
            )));
        };
        if !auth.has_scope(required) {
            // Batch HTTP-id: on the principal-less listener the missing scope is
            // a decision, not a misconfigured token, so say which.
            let why = if crate::auth::is_principal_less(auth) {
                " (this listener has no authenticated principal and is read-only for it: \
                 writes need an OAuth bearer, so they are authored by the caller's own agent)"
            } else {
                ""
            };
            return Err(crate::errors::denied(format!(
                "Forbidden: tool '{tool_name}' requires scope '{required}'{why}"
            )));
        }
        Ok(())
    }

    /// Error for a tool name that **no route owns**: neither the static
    /// `tool_router` nor any mounted federation route.
    ///
    /// # Why this is not `enforce_tool_scope`'s job
    ///
    /// Before this existed, such a name fell through to
    /// [`enforce_tool_scope`](Self::enforce_tool_scope), whose deny-by-default
    /// arm answered `"Forbidden: tool 'X' is not authorized (no scope
    /// mapping)"`. That message describes the caller's credentials, and the
    /// caller's credentials were never consulted — the name simply does not
    /// route. Backlog ee50d10d is that misattribution reported as an
    /// authorization regression: `attach_blob` is a FEDERATED episcience tool
    /// with zero occurrences in this crate, so every call for it while the
    /// extension was unmounted produced an authz-shaped 403 and read as "the
    /// tool lost its authorization mid-session".
    ///
    /// `enforce_tool_scope` KEEPS its deny-by-default arm: it is the
    /// fail-closed gate for any name absent from `SCOPE_MAP`, and narrowing it
    /// to "known tools only" would be a fail-open. This function runs earlier
    /// and only for names that provably route nowhere, so the gate's behaviour
    /// is unchanged for every name it still sees.
    ///
    /// `unhealthy_extensions` comes from
    /// [`SharedFederation::unhealthy_extension_candidates`](crate::federation::SharedFederation::unhealthy_extension_candidates)
    /// — names only, never addresses. A configured-but-unreachable extension is
    /// the single most likely reason a name that *should* route does not, and
    /// saying so converts a dead end into a diagnosis.
    #[must_use]
    pub fn unknown_tool_error(tool_name: &str, unhealthy_extensions: &[String]) -> McpError {
        let mut message = format!(
            "Unknown or unavailable tool '{tool_name}': it is not a kernel tool and no mounted \
             extension provides it. This is a ROUTING failure, not an authorization failure — \
             your token's scopes were never consulted."
        );
        if !unhealthy_extensions.is_empty() {
            message.push_str(&format!(
                " Configured extension(s) currently unreachable: {}. If one of them owns this \
                 tool, it will route again once the gateway reconnects.",
                unhealthy_extensions.join(", ")
            ));
        }
        // INVALID_REQUEST as before; the kind is `not_found` (nothing routes
        // the name), not the `forbidden` the code would read as.
        crate::errors::mcp_error(
            rmcp::model::ErrorCode::INVALID_REQUEST,
            crate::errors::McpErrorKind::NotFound,
            message,
        )
    }

    /// Scope gate for FEDERATED tools, kept deliberately separate from
    /// [`enforce_tool_scope`](Self::enforce_tool_scope).
    ///
    /// Federated tools are NOT in the static `SCOPE_MAP` (its coverage is a
    /// compile-time invariant over kernel tools only), so the static gate would
    /// fail them closed with "no scope mapping". Instead the required scope comes
    /// from the extension's `EPIGRAPH_MCP_EXTENSIONS` config (`scope=…`), passed
    /// here as `required`. Same fail-closed shape as the static gate: no
    /// `AuthContext` (stdio, or middleware bypassed) is a hard reject, and a
    /// caller lacking the extension's scope is forbidden.
    pub fn enforce_federated_scope(
        auth: Option<&epigraph_auth::AuthContext>,
        tool_name: &str,
        required: &str,
    ) -> Result<(), McpError> {
        let Some(auth) = auth else {
            return Err(crate::errors::denied(
                "Unauthorized: federated tools require a Bearer token (no auth context; not \
                 available over stdio)",
            ));
        };
        // A DELEGATED run token never reaches a federated tool, whatever its
        // scopes: the call would forward its bearer to the extension, which
        // runs no delegation check of its own.
        if auth.delegated_by.is_some() {
            return Err(crate::errors::denied(format!(
                "Forbidden: federated tool '{tool_name}' is unavailable to a delegated run \
                 token (its bearer is never forwarded to an extension)"
            )));
        }
        if !auth.has_scope(required) {
            return Err(crate::errors::denied(format!(
                "Forbidden: federated tool '{tool_name}' requires scope '{required}'"
            )));
        }
        Ok(())
    }

    /// Refuse every FEDERATED tool to an ELEVATED request (elevation plan
    /// EL-10; review cp1 COR-1's residual). A federated call is proxied to the
    /// extension under the caller's own token before `call_tool` reaches
    /// [`Self::refuse_elevated_write`] or the per-access recorder, so an
    /// elevated one would be neither held read-only nor recorded. A request
    /// that is not elevated passes.
    ///
    /// # Errors
    /// The `ELEVATED READ-ONLY` refusal when `elevated`.
    pub fn refuse_elevated_federated(elevated: bool, tool_name: &str) -> Result<(), McpError> {
        if !elevated {
            return Ok(());
        }
        Err(crate::errors::denied(format!(
            "ELEVATED READ-ONLY: federated tool '{tool_name}' is unavailable to an elevated \
             request (a federated call is neither recorded nor held read-only); call it with \
             an unelevated token"
        )))
    }

    /// Refuse a WRITE tool to an ELEVATED request, at dispatch (elevation plan
    /// §1.4: the elevated viewer is read-only).
    ///
    /// A write tool is one whose `SCOPE_MAP` scope is not a `:read` scope (an
    /// unmapped name counts as a write; `enforce_tool_scope` refuses it first
    /// anyway). Only a request that CAN be elevated pays for the check: a token
    /// carrying an elevation claim (`elv`), or, with the connector switch on, a
    /// token carrying a family. Its viewer is resolved exactly as the tool
    /// would resolve it (`tools::viewer::request_viewer`), and refused when
    /// elevated, with the `ELEVATED READ-ONLY` refusal `begin_as` gives. An
    /// ended or expired session's claim is not elevated, so its writes pass
    /// here. (The REST API is stricter since EL-10: it refuses every non-GET
    /// request whose token carries an elevation claim at all,
    /// `epigraph-api`'s `middleware::elevated_access::elevated_write_refusal`.
    /// MCP decides on the live session because connector mode has no claim.)
    ///
    /// This is the chokepoint for EVERY write tool, including those that never
    /// call `write_identity` (the admin maintenance tools, the sheaf and theme
    /// writes); `write_identity` and the detached ingests refuse an elevated
    /// viewer too, as a second layer for tools driven without dispatch.
    /// stdio (`auth == None`) never elevates and is not checked.
    ///
    /// # Errors
    /// The refusal, or the viewer resolution's own error.
    pub async fn refuse_elevated_write(
        &self,
        auth: Option<&epigraph_auth::AuthContext>,
        tool_name: &str,
    ) -> Result<(), McpError> {
        let Some(auth) = auth else {
            return Ok(());
        };
        if !crate::scope_map::tool_writes(tool_name) {
            return Ok(());
        }
        let admin = crate::scope_map::required_scope(tool_name)
            .is_some_and(epigraph_auth::is_admin_only_scope);
        let say_where = |mut e: McpError| {
            // An ADMIN write (plan EQ-5): say where it runs instead.
            if admin {
                e.message = std::borrow::Cow::Owned(format!(
                    "{}. Admin writes run through `epigraph-operator` on the maintenance DSN \
                     while elevated",
                    e.message
                ));
            }
            e
        };
        // THE DISPATCH DECISION BINDS. `auth.elevation` is set only by
        // `call_tool` after `elevation_at_dispatch` saw a live session, and the
        // scope gate has already granted the admin-only read scopes from it
        // (`AuthContext::has_scope`). Re-resolving below could see the session
        // ended in between and let a write through on scopes only the
        // elevation granted, so a request dispatch called elevated stays
        // elevated here. (`sudo`/`unsudo` are not resolved at dispatch, so
        // their `elevation` is never set.)
        if auth.elevation.is_some() {
            return Err(say_where(crate::errors::db_caller_error(
                epigraph_db::DbError::ElevatedReadOnly,
            )));
        }
        let may_be_elevated = auth.elevation_claim.is_some()
            || (self.connector_elevation && auth.family_id.is_some());
        if !may_be_elevated {
            return Ok(());
        }
        let viewer = crate::tools::viewer::request_viewer(self, Some(auth)).await?;
        crate::write_identity::refuse_elevated(&viewer).map_err(say_where)
    }

    /// Decide, ONCE at dispatch, whether an HTTP request is ELEVATED (elevation
    /// plan EL-8, `crate::elevated_access`): only a request that may be (a
    /// token carrying an elevation claim, or a family with the connector
    /// switch on) pays for the resolution. Elevated: the viewer, whose call
    /// `call_tool` then records before returning its result. Not elevated:
    /// `None`, and the claim and family are STRIPPED from `auth` so the tool
    /// cannot resolve an elevated viewer the recorder did not see. stdio
    /// (`auth == None`) never elevates.
    ///
    /// # Errors
    /// The viewer resolution's own error.
    pub async fn elevation_at_dispatch(
        &self,
        auth: Option<&mut epigraph_auth::AuthContext>,
    ) -> Result<Option<epigraph_db::Viewer>, McpError> {
        let Some(auth) = auth else {
            return Ok(None);
        };
        let may_be_elevated = auth.elevation_claim.is_some()
            || (self.connector_elevation && auth.family_id.is_some());
        if !may_be_elevated {
            return Ok(None);
        }
        let viewer = crate::tools::viewer::request_viewer(self, Some(auth)).await?;
        if viewer.is_elevated() {
            return Ok(Some(viewer));
        }
        auth.elevation_claim = None;
        auth.family_id = None;
        Ok(None)
    }

    /// The admin-scope switch for one HTTP call (elevation plan EL-10): read
    /// on this server's pool through the shared cache, failing closed
    /// ([`epigraph_db::AdminScopeArmingCache::armed`]).
    pub async fn admin_scope_posture(&self) -> epigraph_auth::AdminScopePosture {
        if self.admin_scope_arming.armed(&self.pool).await {
            epigraph_auth::AdminScopePosture::Armed
        } else {
            epigraph_auth::AdminScopePosture::Unarmed
        }
    }

    /// The `AuthContext` a `tools/list` answer is decided on (elevation plan
    /// EL-11): the admin-scope switch read (as `call_tool` reads it, for a
    /// token it can change an answer for) and, for a request that may be
    /// elevated, the database-checked elevation. Nothing is stripped (this
    /// copy reaches no tool) and nothing is recorded: a listing reads no row.
    /// A resolution error leaves the request unelevated (the narrower list).
    pub async fn listing_auth(
        &self,
        mut auth: epigraph_auth::AuthContext,
    ) -> epigraph_auth::AuthContext {
        if auth.carries_switch_decided_scope() {
            auth.admin_scopes = self.admin_scope_posture().await;
        }
        let may_be_elevated = auth.elevation_claim.is_some()
            || (self.connector_elevation && auth.family_id.is_some());
        if may_be_elevated {
            match crate::tools::viewer::request_viewer(self, Some(&auth)).await {
                Ok(viewer) => {
                    auth.elevation = viewer.elevation().map(|e| epigraph_auth::ElevationRef {
                        session_id: e.session_id,
                        family_id: e.family_id,
                    });
                }
                Err(e) => tracing::warn!(
                    error = %e.message,
                    "tools/list: elevation not resolved; listing as unelevated"
                ),
            }
        }
        auth
    }

    /// Whether `auth`'s principal holds a live elevating role (operator
    /// ruling D2), asked of the database on a connection stamped with its
    /// plain scoped viewer (123's `epigraph_holds_role` is subject-bound).
    /// `false`, without a round trip, for a token that is not a human
    /// client's naming its principal; `false` on any error or with no
    /// tenancy-aware pool (the narrower list).
    pub async fn holds_elevating_role(&self, auth: &epigraph_auth::AuthContext) -> bool {
        if !crate::tools::elevation::may_hold_an_elevating_role(auth) {
            return false;
        }
        let (Some(principal), Some(scoped)) = (auth.agent_id, self.scoped.as_ref()) else {
            return false;
        };
        let answer = async {
            let viewer = epigraph_db::visibility::Viewer::resolve(&self.pool, principal).await?;
            let mut read = scoped.read_as(&viewer).await?;
            let held =
                epigraph_db::RoleAssignmentRepository::holds_elevating_role(&mut read, principal)
                    .await?;
            read.commit().await?;
            Ok::<bool, epigraph_db::DbError>(held)
        }
        .await;
        answer.unwrap_or_else(|e| {
            tracing::warn!(error = %e, "tools/list: the elevating-role check failed; not listing sudo");
            false
        })
    }

    /// The tools listed to one caller (elevation plan EL-11): every kernel
    /// tool [`crate::tools::elevation::listed`] admits, then every federated
    /// tool when [`Self::lists_federated_tools`] says this caller can call one.
    /// `auth` is `None` on stdio; over HTTP it must already carry the
    /// switch and the elevation ([`Self::listing_auth`], or `call_tool`'s
    /// dispatch for `list_mcp_tools`). The ONE manifest rule `list_tools` and
    /// `list_mcp_tools` share, so neither can bypass the other.
    pub async fn manifest_for(
        &self,
        http: bool,
        auth: Option<&epigraph_auth::AuthContext>,
    ) -> Vec<rmcp::model::Tool> {
        let holder = match (http, auth) {
            (true, Some(a)) => self.holds_elevating_role(a).await,
            _ => false,
        };
        let caller = crate::tools::elevation::ManifestCaller {
            http,
            auth,
            holds_elevating_role: holder,
            connector_elevation: self.connector_elevation,
        };
        let mut tools: Vec<rmcp::model::Tool> = self
            .tool_router
            .list_all()
            .into_iter()
            .filter(|t| crate::tools::elevation::listed(t.name.as_ref(), &caller))
            .collect();
        if Self::lists_federated_tools(http, auth) {
            tools.extend(self.federation.list_federated_tools());
        }
        tools
    }

    /// Whether a caller is listed the federated tools: only one that
    /// presented a bearer token, over HTTP (backlog b6559e75).
    ///
    /// `call_tool` proxies a federated call under a token exchanged for the
    /// CALLER's own bearer,
    /// and refuses one it has no bearer to forward. A caller without one
    /// (stdio, which carries no `AuthContext`; an HTTP listener with no auth
    /// layer; the unauthenticated listener, whose injected context is
    /// principal-less and comes with no token) would be shown tools it can
    /// never call, and the manifest would mislead every client that plans from
    /// it.
    #[must_use]
    pub fn lists_federated_tools(http: bool, auth: Option<&epigraph_auth::AuthContext>) -> bool {
        http && auth.is_some_and(|a| !crate::auth::is_principal_less(a))
    }

    /// Replace the admin-scope switch's cache with one whose reads stand for
    /// `ttl` (`Duration::ZERO`: every call reads the switch). For tests that
    /// arm or disarm mid-run.
    #[must_use]
    pub fn with_admin_scope_arming_ttl(mut self, ttl: std::time::Duration) -> Self {
        self.admin_scope_arming = Arc::new(epigraph_db::AdminScopeArmingCache::with_ttl(ttl));
        self
    }

    /// Set how long a principal's `OPERATED_BY` lineage write short-circuits
    /// after it succeeds (default [`DEFAULT_AUTH_LINEAGE_TTL`]). For tests that
    /// retract a lineage edge and watch it come back without a restart.
    ///
    /// Consumed-self builder, like [`Self::with_admin_scope_arming_ttl`].
    /// Sessions of a [`SessionFactory`] are clones of the template, so they
    /// carry it.
    #[must_use]
    pub fn with_auth_lineage_ttl(mut self, ttl: std::time::Duration) -> Self {
        self.auth_lineage_ttl = ttl;
        self
    }

    /// Serve the readers' `space` parameter for the space `embedder` is bound
    /// to (backlog e54da21d).
    ///
    /// Consumed-self builder, like [`Self::with_auth_lineage_ttl`].
    #[must_use]
    pub fn with_space_embedder(mut self, embedder: SpaceEmbedder) -> Self {
        let mut embedders = (*self.space_embedders).clone();
        embedders.insert(embedder.space.clone(), embedder);
        self.space_embedders = Arc::new(embedders);
        self
    }

    /// The query embedder of `space`.
    ///
    /// # Errors
    /// `invalid_params` when this server has none for it, an internal error
    /// when the configured one does not run the space's model, weights and
    /// dimension.
    fn space_embedder(
        &self,
        space: &epigraph_db::StoredSpace,
    ) -> Result<&dyn epigraph_embeddings::service::EmbeddingService, McpError> {
        let embedder = self.space_embedders.get(space.name()).ok_or_else(|| {
            crate::errors::from_service(epigraph_service::spaces::no_provider(space))
        })?;
        let differs = if embedder.model != space.model() {
            "model"
        } else if embedder.weights_hash.as_deref() != space.weights_hash() {
            "weights"
        } else if embedder.service.dimension() != space.dimension() as usize {
            "dimension"
        } else {
            return Ok(embedder.service.as_ref());
        };
        Err(crate::errors::internal_error_text(format!(
            "the embedder configured for space {} does not match the registered {differs} of that \
             space, so nothing was searched",
            space.name()
        )))
    }

    /// `text` embedded by `space`'s own provider, for every reader that embeds.
    ///
    /// A failure is an error in all of them. The default space's readers may
    /// fall back to text matches when their embedder fails; a page of those
    /// labelled with a named space would pass for that space's answer.
    pub(crate) async fn embed_in_space(
        &self,
        space: &epigraph_db::StoredSpace,
        text: &str,
    ) -> Result<Vec<f32>, McpError> {
        self.space_embedder(space)?
            .generate_query(text)
            .await
            .map_err(|e| {
                crate::errors::internal_error_logged(
                    format!(
                        "could not embed the query for space {}; the detail is in the server log",
                        space.name()
                    ),
                    e,
                )
            })
    }

    /// Return an error if the server is in read-only mode.
    ///
    /// Not the dispatch gate: [`Self::refuse_if_read_only`] refuses every
    /// write tool in `call_tool`. This guards a tool function a test or
    /// another module calls directly, past dispatch (`tools::matching`).
    pub(crate) fn reject_if_read_only(&self) -> Result<(), McpError> {
        if self.read_only {
            Err(crate::errors::denied(
                "Server is in read-only mode. Write operations are disabled.",
            ))
        } else {
            Ok(())
        }
    }

    /// The read-only dispatch gate (backlog 9ab1ffcb): on a `--read-only`
    /// server, refuse `tool_name` when its `SCOPE_MAP` scope is not a `:read`
    /// scope ([`crate::scope_map::tool_writes`]; an unmapped tool is refused).
    ///
    /// Derived from the map, so a new write tool is refused without a line of
    /// its own, before rmcp parses its arguments and before its wrapper
    /// resolves a viewer. Federated tools never reach it: they are proxied
    /// under the caller's own token before this gate.
    ///
    /// # Errors
    /// The read-only refusal (kind `forbidden`).
    pub fn refuse_if_read_only(&self, tool_name: &str) -> Result<(), McpError> {
        if crate::scope_map::tool_writes(tool_name) {
            self.reject_if_read_only()
        } else {
            Ok(())
        }
    }
}

#[tool_router]
impl EpiGraphMcpFull {
    #[must_use]
    pub fn new(pool: PgPool, signer: AgentSigner, embedder: McpEmbedder, read_only: bool) -> Self {
        Self::new_with_federation(
            pool,
            signer,
            embedder,
            read_only,
            crate::federation::SharedFederation::empty(),
            None,
        )
    }

    /// Like [`new`](Self::new) but with a caller-supplied federation registry.
    /// `main` uses this for the stdio path so stdio's `list_tools` surfaces the
    /// same federated tools as the HTTP path (the registry is populated at build
    /// time with the discovery service token, independent of transport).
    #[must_use]
    pub fn new_with_federation(
        pool: PgPool,
        signer: AgentSigner,
        embedder: McpEmbedder,
        read_only: bool,
        federation: crate::federation::SharedFederation,
        llm_identity: Option<(String, String)>,
    ) -> Self {
        Self {
            tool_router: Self::tool_router(),
            ingest_walks: ingest_walks_for(&pool),
            ctx: epigraph_service::Ctx::new(pool, Arc::new(signer), llm_identity),
            embedder: Arc::new(embedder),
            read_only,
            federation,
            signer_identity_declared: true,
            seen_auth_lineage: Arc::new(Mutex::new(HashMap::new())),
            auth_lineage_ttl: DEFAULT_AUTH_LINEAGE_TTL,
            space_embedders: Arc::default(),
            connector_elevation: false,
            run_tokens: epigraph_db::RunTokens::Off,
            admin_scope_arming: Arc::new(epigraph_db::AdminScopeArmingCache::default()),
            public_base_url: None,
            compound_write_guard: epigraph_engine::belief_modes::current().compound_write_guard(),
            contradict_compound_guard: epigraph_engine::belief_modes::current()
                .contradict_compound_guard(),
        }
    }

    /// Attach a [`epigraph_db::ScopedPool`] to an already-built server.
    ///
    /// The only way `self.scoped` becomes `Some`, and therefore the only way the
    /// write path can stamp a connection with the author's tenancy context
    /// (`crate::claim_helper::begin_author_stamped_tx`). Consumed and returned so
    /// it composes with the four existing constructors rather than forcing a
    /// fifth:
    ///
    /// **This does NOT enable the three maintenance tools, and a reader
    /// reasonably expects that it would.** Those tools run on a connection leased
    /// from a separate, privileged maintenance pool that must be attached to the
    /// `ScopedPool` itself (`ScopedPool::with_maintenance_pool`, done by `main`
    /// only when the maintenance DSN's boot probe passes). Without one,
    /// `maintenance_viewer` refuses them, because a bypass viewer spent on the
    /// application pool returns zero rows with no error.
    /// `maintenance.rs::tests::attaching_a_scoped_pool_does_not_enable_the_maintenance_tools`
    /// is the pin.
    ///
    /// ```ignore
    /// let server = EpiGraphMcpFull::new(pool, signer, embedder, ro)
    ///     .with_scoped_pool(scoped);
    /// ```
    #[must_use]
    pub fn with_scoped_pool(mut self, scoped: epigraph_db::ScopedPool) -> Self {
        self.ctx = self.ctx.with_scoped_pool(scoped);
        self
    }

    /// The set of detached tasks this server (and every clone of it) has
    /// running. `main` takes it before handing the server to the stdio
    /// transport, and waits on it after the client disconnects.
    #[must_use]
    pub fn background_tasks(&self) -> crate::background::BackgroundTasks {
        self.background.clone()
    }

    /// Set what a textless BBA write aimed at a compound does (see the
    /// field's doc; every constructor takes the process's configured mode).
    #[must_use]
    pub fn with_compound_write_guard(
        mut self,
        guard: epigraph_engine::belief_modes::CompoundWriteGuard,
    ) -> Self {
        self.compound_write_guard = guard;
        self
    }

    /// Set what a `contradicts` / `refutes` edge onto an undecomposed
    /// compound-looking target does (see the field's doc; every constructor
    /// takes the process's configured mode).
    #[must_use]
    pub fn with_contradict_compound_guard(
        mut self,
        guard: epigraph_engine::belief_modes::ContradictCompoundGuard,
    ) -> Self {
        self.contradict_compound_guard = guard;
        self
    }

    /// Switch connector-mode elevation on or off (see the field's doc; OFF is
    /// the default and the operator ruling until plan EQ-7 is decided).
    #[must_use]
    pub fn with_connector_elevation(mut self, enabled: bool) -> Self {
        self.connector_elevation = enabled;
        self
    }

    /// Set the delegated run-token switch (see the field's doc; OFF is the
    /// default).
    #[must_use]
    pub fn with_run_tokens(mut self, run_tokens: epigraph_db::RunTokens) -> Self {
        self.run_tokens = run_tokens;
        self
    }

    /// Set the public origin `sudo` names the ceremony page under (the API's
    /// `EPIGRAPH_PUBLIC_BASE_URL`; a trailing `/` is dropped). `None`, or a
    /// blank value: `sudo` refuses.
    #[must_use]
    pub fn with_public_base_url(mut self, base: Option<String>) -> Self {
        self.public_base_url = base
            .map(|b| b.trim().trim_end_matches('/').to_string())
            .filter(|b| !b.is_empty());
        self
    }

    /// Declare that this server's `pool` is a PRIVILEGED (BYPASSRLS)
    /// maintenance pool, so a write path that would otherwise stamp a
    /// connection may run a plain transaction on it instead. `reason` is
    /// required and is logged by the paths that honour it.
    ///
    /// Honoured today ONLY by the document ingest walk on this server's `Ctx`
    /// (`epigraph_service::ingest`, reached through the thin
    /// `tools::ingestion::do_ingest_document` / `_spine` wrappers), which the
    /// operator `ingest-document` CLI drives on `MaintenancePool`. Every other write path
    /// still requires [`Self::with_scoped_pool`] and fails closed without it.
    #[must_use]
    pub fn on_a_privileged_pool(mut self, reason: &'static str) -> Self {
        self.ctx = self.ctx.on_a_privileged_pool(reason);
        self
    }

    /// Create from pre-wrapped `Arc` values (for HTTP transport factory closure).
    /// Federation defaults to empty; the HTTP factory in `main` uses
    /// [`new_shared_with_federation`](Self::new_shared_with_federation) to inject
    /// the live registry per session.
    #[must_use]
    pub fn new_shared(
        pool: PgPool,
        signer: Arc<AgentSigner>,
        embedder: Arc<McpEmbedder>,
        read_only: bool,
    ) -> Self {
        Self::new_shared_with_federation(
            pool,
            signer,
            embedder,
            read_only,
            crate::federation::SharedFederation::empty(),
            None,
        )
    }

    /// Like [`new_shared`](Self::new_shared) but with a caller-supplied
    /// federation registry. The HTTP transport factory closure in `main` clones
    /// the one `SharedFederation` built at boot into every per-session server
    /// via this constructor, so a reconnect on the shared registry is visible to
    /// every session immediately.
    #[must_use]
    pub fn new_shared_with_federation(
        pool: PgPool,
        signer: Arc<AgentSigner>,
        embedder: Arc<McpEmbedder>,
        read_only: bool,
        federation: crate::federation::SharedFederation,
        llm_identity: Option<(String, String)>,
    ) -> Self {
        Self {
            tool_router: Self::tool_router(),
            ingest_walks: ingest_walks_for(&pool),
            ctx: epigraph_service::Ctx::new(pool, signer, llm_identity),
            embedder,
            read_only,
            federation,
            signer_identity_declared: true,
            seen_auth_lineage: Arc::new(Mutex::new(HashMap::new())),
            auth_lineage_ttl: DEFAULT_AUTH_LINEAGE_TTL,
            space_embedders: Arc::default(),
            connector_elevation: false,
            run_tokens: epigraph_db::RunTokens::Off,
            admin_scope_arming: Arc::new(epigraph_db::AdminScopeArmingCache::default()),
            public_base_url: None,
            compound_write_guard: epigraph_engine::belief_modes::current().compound_write_guard(),
            contradict_compound_guard: epigraph_engine::belief_modes::current()
                .contradict_compound_guard(),
        }
    }

    /// Mark this server's signer identity as GENERATED — i.e. the operator
    /// declared neither `--agent-key` nor `--agent-model`, so
    /// `main::select_signer` fell through to `AgentSigner::generate()` and the
    /// signer is a fresh random keypair that exists only for this process.
    ///
    /// The single consumer is
    /// [`crate::tools::workflow_authority`]: a random per-process signer's
    /// agent authored nothing that existed before it, so the workflow gate
    /// refuses its mutations outright rather than compare against it. (Claim
    /// control asks the owner group and does not read the flag.)
    ///
    /// Consumed-self builder rather than a constructor parameter: both
    /// `new_*_with_federation` signatures already carry six arguments and every
    /// caller except `main` wants the strict default.
    #[must_use]
    pub fn with_generated_signer_identity(mut self) -> Self {
        self.signer_identity_declared = false;
        self
    }

    /// Name this server's agent by a separate IDENTITY public key (agent
    /// identity lineage design D1, D2): [`Self::agent_id`] finds or creates the
    /// agent by `key`, while every signature is still the signer's. Used by
    /// `main` in the separate-signing-key mode, which is stdio-only, after
    /// [`crate::signing_identity::check_signing_key`] has confirmed that the
    /// signer is an active `signing` key of that agent.
    ///
    /// Consumed-self builder, for the same reason as
    /// [`Self::with_generated_signer_identity`]. Sessions of a
    /// [`SessionFactory`] are clones of the template, so they carry it.
    #[must_use]
    pub fn with_identity_public_key(mut self, key: [u8; 32]) -> Self {
        self.ctx = self.ctx.with_identity_public_key(key);
        self
    }

    /// The public key this server's agent is found by: the declared identity
    /// key, else the signer's own.
    #[must_use]
    pub fn identity_key(&self) -> [u8; 32] {
        self.ctx.identity_key()
    }

    // ── Claims ──

    #[tool(
        description = "Submit an epistemic claim with evidence. The full evidence text is preserved for human audit. Supports all evidence types; the type describes the evidence and does not weight the belief: confidence is wired once as an agent assessment (0.6x). Prefer this over memorize when you have a source or data to cite. The claim is authored by the calling agent (your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write; this server's own agent on stdio) and owned by its personal group, or its operator's when operator-linked. A call is refused with nothing written when that personal-group membership was revoked or (HTTP) the agent has no live writable membership at all; restoring it is an operator action. All-or-nothing: the claim, its evidence, reasoning trace, verb-edges and its Dempster-Shafer belief commit together; if the belief cannot be wired nothing is written, so a retry is safe. Only the embedding is best-effort after commit (embedded=false). When the claim already existed the response carries deduplicated {by: 'content_hash' | 'novelty_gate', existing_claim_id, inputs_applied, inputs_discarded}. content_hash (you already stored identical content): labels merge and a new evidence row and trace are recorded, with a CORROBORATED edge (a repeat is not a second AUTHORED); belief and truth_value do not change. novelty_gate (a near-identical current claim, possibly another agent's): no claim row is written and your evidence corroborates it (corroboration {claim_id, evidence_id}: an evidence row, its BBA and a CORROBORATED edge), or, when you may not attach to it, your own claim is inserted (corroboration.refused). After such an attach truth_value and content_hash are null when the write succeeded but reading the existing claim back failed; do not retry. If the gate could not run, gate_skipped {reason} says so. HTTP POST /api/v1/claims runs no novelty gate. A response may carry atomicity {sentences, clause_joins, quantities, conjunct_count, note} when the text asserts several things (see screen_claim_atomicity); a warning only. Details: docs/architecture/mcp-tool-reference.md#submit_claim"
    )]
    async fn submit_claim(
        &self,
        Parameters(params): Parameters<SubmitClaimParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::claims::submit_claim(self, viewer, params, auth).await
    }

    #[tool(
        description = "Query epistemic claims by belief-score range (min_truth / max_truth), newest first. The score is the claim's Dempster-Shafer pignistic probability when it has DS state, else its authored truth_value: the same score recall's min_truth gates on, so a claim refuted by epistemic edges is found by max_truth even while its stale truth_value is high. Each result carries truth_value (the authored value, unchanged) and belief_score (what the range compared). currency = current (default) | superseded | all selects the retirement population, as on query_claims_by_label (is_current is its deprecated alias). exclude_spine=true drops every claim whose properties.level is 0-2 before the limit applies: document thesis/section/paragraph nodes (headings, keyword lists, captions, transcript turns) and workflow thesis/phase/step nodes alike, keeping atoms (level 3) and unleveled claims. created_after / created_before (RFC 3339, both inclusive, applied in SQL before limit) with offset page through EVERY claim you may read that was created in a window, newest first with ties broken by id, so stepping offset by limit lists each row once and a short page is the last, provided no claim is written into the window between pages (offsets are positional; see created_before); an inverted window or a negative offset is refused as invalid params. Returns claims with their labels and retirement state. Details: docs/architecture/mcp-tool-reference.md#query_claims"
    )]
    async fn query_claims(
        &self,
        Parameters(params): Parameters<QueryClaimsParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::claims::query_claims(self, viewer, params).await
    }

    #[tool(
        description = "List claims that have NEVER been decomposed — claims that are neither parent (source) nor child (target) of any decomposes_to edge. These are standalone claims from non-hierarchical paths (memorize, submit_claim, legacy imports). Excludes host-telemetry claims and content <=10 chars. Ordered oldest-first. Step 1 of the 'Process undecomposed claims through decomposition pipeline' workflow. Each row carries looks_atomic. Rows with looks_atomic=true are terminal by policy (one sentence, at most 160 chars): decompose_claims skips them by default, they never get a decomposes_to edge and so stay in this list, and they are NOT a backlog or a defect; do not file them. Feed only looks_atomic=false claim_ids to the decompose_claims CLI. This list's row count is not a progress measure; decompose_claims' selection line (eligible claims) is. Each row also carries conjunct_estimate (a deterministic estimate of how many independent assertions the text makes) and conjunct_signals (the rules behind an estimate above 1: sentences, semicolon, coordination, enumeration, respectively). Both are advisory: they change neither looks_atomic nor what decompose_claims selects, and a looks_atomic=true row stays terminal whatever its estimate."
    )]
    async fn query_undecomposed_claims(
        &self,
        Parameters(params): Parameters<crate::types::QueryUndecomposedClaimsParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::claims::query_undecomposed_claims(self, viewer, params).await
    }

    #[tool(
        description = "Screen claims for compound content by id: an estimate of how many logically independent assertions each makes. Returns {claims: [{claim_id, content (first 300 characters), content_truncated, is_current, sentences, clause_joins (a semicolon, or a comma followed by and / but / yet / so / while / whereas / although / though / which, but not the and closing a comma list), quantities (distinct numbers; a dash range is one, numbers glued to a word such as CO2 and bare years are none), conjunct_count = sentences + clause_joins, or ceil(quantities / 2) if larger, unless the numbers form one list of values (one assertion); a heading that only names a section counts none, is_compound (conjunct_count >= 2), decomposes_to_children, decomposes_to_parents, labelled_compound_atom}], not_found}. A heuristic for warning and discovery (long narrative claims are legitimate); only the opt-in compound-contradiction guard (see link_epistemic) refuses on it. 1 to 200 ids; an id you cannot read is in not_found, exactly like one that names nothing, and a hidden edge or neighbour is in no count."
    )]
    async fn screen_claim_atomicity(
        &self,
        Parameters(params): Parameters<crate::types::ScreenClaimAtomicityParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::atomicity::screen_claim_atomicity(self, viewer, params).await
    }

    #[tool(
        description = "Find compound claims REGARDLESS of their decomposes_to edges, which query_undecomposed_claims cannot: it excludes every claim with such an edge, so a compound atom never reaches it. Walks current claims oldest first (population \"atoms\", the default: targets of an in-force decomposes_to edge; or \"all\"), screens each as screen_claim_atomicity does, and returns those with conjunct_count >= min_conjuncts (default 2), by default only those with no in-force decomposes_to children (leaves_only), each in screen_claim_atomicity's row shape. Returns {claims, scanned, next_cursor, exhausted}: one call screens at most max_scan claims of the population (default 2000; for atoms the database may read more rows to find them) and stops at limit hits (default 50); pass next_cursor as after to continue. Feed the claim_ids to decompose_claims --redecompose --ids-file to split them. Only claims you may read are walked."
    )]
    async fn query_compound_claims(
        &self,
        Parameters(params): Parameters<crate::types::QueryCompoundClaimsParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::atomicity::query_compound_claims(self, viewer, params).await
    }

    #[tool(
        description = "Find a person, an LLM agent or a system identity by NAME (or by the exact ORCID / ROR id on its own record; the ORCID a document gives for an author is not searched, so look an ingested author up by name). Case-, accent- and punctuation-folded; an ORCID matches with or without hyphens or the orcid.org prefix; ranked orcid/ror > exact > prefix > similar (trigram), then oldest first. A PERSON is named only to readers the visibility rule admits (itself, admins, co-members, everyone once it opted in with set_profile_visibility or made a public assertion, readers of what it filed or countersigned); to anyone else it reads as a nameless service principal (display_name oauth:<client row id>, kind unknown, no roles) and is never found by its name or ORCID. Each result: id, display_name, kind (human / llm_agent / system / role / ingest_author / unknown, from evidence you may see), kind_evidence, roles, role_attachments (shown only to the agent, its live human and maintenance sessions), orcid / ror_id (visible profile only), operator_human {id, display_name} (its live operator link, else its client allowance; never an OPERATED_BY edge), linked_identities (on a person), created_at, counts (authored_papers, pending_authored_papers, asserted_claims; only over what you can read, capped at 10000 with capped=true), tier and score. kind and role filters apply before the limit; candidates_truncated=true means more than 200 matched, so narrow the name. Matches display_name only, never contact fields. Same rules as GET /api/v1/agents/search. Details: docs/architecture/mcp-tool-reference.md#find_agent"
    )]
    async fn find_agent(
        &self,
        Parameters(params): Parameters<crate::types::FindAgentParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::agent_lookup::find_agent(self, viewer, params).await
    }

    #[tool(
        description = "Look up one agent by id (for example the agent_id of a claim, to name who filed it). Returns the same card as find_agent: id, display_name, kind and kind_evidence, roles, role_attachments (rows not detached and inside their window now; the agent itself, its live human and privileged maintenance sessions only), orcid / ror_id (visible profiles only), operator_human (the human it is currently bound to: its id shown to every reader, its display_name only to readers that human is named to; null once its link is retired). A person you are not admitted to see reads as a nameless OAuth service principal (display_name its oauth:<client row id> placeholder, kind unknown, no roles), exactly as find_agent describes; its id is never withheld, created_at and counts computed over what you can read (workflow_attribution author names never count). A person also lists linked_identities (ingest author records linked to it; its counts include their rows); such a record names it in linked_to. An id with no agent is invalid_params (agent <id> not found), as get_claim reports a missing claim."
    )]
    async fn get_agent(
        &self,
        Parameters(params): Parameters<crate::types::GetAgentParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::agent_lookup::get_agent(self, viewer, params).await
    }

    #[tool(
        description = "Countersign an authorship another ingester named you on: confirm or decline it. When an ingest names an author it neither is nor operates, that authorship is the ingester's word, marked pending_countersign (query_paper, get_claim's pending_authors, the agent card's pending_authored_papers). Only the named agent itself, or its live human operator (its operator link while not retired, else its unrevoked client allowance; pass agent_id), may act on it. confirm: the naming stops being pending everywhere (the card counts the paper under authored_papers, get_claim lists you as a primary author where that ingest recorded you, query_paper clears the flag); the ingester's asserts it never wrote for you are not added, so asserted_claims does not move. decline: the naming is retracted and is never shown again; it never stops your own later ingest of the document. The signed edge is not edited: the decision is recorded beside it, and every act is audited. Returns {paper_id, decision, changed: [{edge_id, ingested_by, outcome}]}; nothing pending (never pending, already confirmed or declined) returns changed: [] with a message and writes nothing. The id of a paper since merged into another copy of the same document acts on that copy when you can read both: paper_id is then the surviving paper and resolved_from the id you gave. Refused, with nothing written, for anyone else."
    )]
    async fn countersign_authorship(
        &self,
        Parameters(params): Parameters<crate::types::CountersignAuthorshipParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::agent_lookup::countersign_authorship(self, viewer, params).await
    }

    #[tool(
        description = "Link a document ingest's person author record to the registered human it is, so get_agent and find_agent show one person. Admin only (a live instance admin). Audited; writes no edge, claim or signature and grants no write right. Refusals: AIL01 not admin, AIL02 bad argument, AIL03 not such a record, AIL04 not a registered human, AIL05 two humans, AIL06 already linked. REST: POST /api/v1/admin/agents/:human_id/identity-links."
    )]
    async fn link_agent_identity(
        &self,
        Parameters(params): Parameters<crate::tools::agent_lookup::LinkAgentIdentityParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::agent_lookup::link_agent_identity(self, viewer, params).await
    }

    #[tool(
        description = "End a link_agent_identity link (audited; the row stays, the cards split, it may be re-linked). Admin only. Refusals: AIL01 not admin, AIL02 bad argument, AIL07 no such link, AIL08 already unlinked. REST: DELETE /api/v1/admin/agents/:human_id/identity-links/:link_id."
    )]
    async fn unlink_agent_identity(
        &self,
        Parameters(params): Parameters<crate::tools::agent_lookup::UnlinkAgentIdentityParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::agent_lookup::unlink_agent_identity(self, viewer, params).await
    }

    #[tool(
        description = "Correct the name of an author record that a document ingest created (a misspelling, a lost accent). Admin only (a live instance admin); it corrects nothing while admin scopes are armed. Audited with both names; changes only the author record's own name, no edge, claim, key or ORCID. An author with an ORCID stays listed on each paper under that paper's spelling. A document, the same one again too, is still matched on the ORCID or name first recorded: one that gives the corrected name and no ORCID may get an author record of its own. Refusals: AIL01 not admin, AIL02 bad name or reason (at most 2000 characters), or not a public author record, AIL03 not known to be only one person's author record, or merged. REST: PUT /api/v1/admin/agents/:id/author-name."
    )]
    async fn correct_author_name(
        &self,
        Parameters(params): Parameters<crate::tools::agent_lookup::CorrectAuthorNameParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::agent_lookup::correct_author_name(self, viewer, params).await
    }

    #[tool(
        description = "Retrieve a single epistemic claim by its UUID, including full epistemic state, `open_challenge_count` (open challenges on it that you may read: pending or under_review; they change no belief; list_challenges returns them), `source_urls` (URLs of its evidence), `datasets` (its dataset evidence: {evidence_id, type: \"dataset\", root_uri, manifest_uri, manifest_blob_id, manifest_hash, hash_algorithm, file_count, total_bytes, sample_id, blob_ids}), and `authored_by`, tagged by `source`. `source: \"agent\"` (the filer is the author): `agent` {id, display_name}; `human` {id, display_name}, the human the agent was bound to WHEN IT FILED the claim (null when none), never inferred from an OPERATED_BY edge; `prompt_snapshot` {snapshot_id, model, prompt_hash, started_at}, shown only to the agent's linked human and admins. `source: \"literature\"` (the creating ingest recorded that a document created it): `paper` {paper {id, doi, title}, authors (the primary authors the creating ingest recorded, or an operator's replacement of one), pending_authors (named, not yet countersigned, never primary), added_authors (added by a later ingest, never primary), authors_truncated} and `ingested_by` {agent, human, prompt_snapshot}. Both carry `corroborated_by` (other readable documents that recorded the claim, at most 10), `corroborated_by_truncated`, `ingesters` [{agent, human, paper_id, created_claim, recorded_at}] and `ingesters_truncated`. Every id is shown; a display_name only to readers that person is named to (else its oauth:<client row id> placeholder). A part you may not see is null, exactly as a part that does not exist. workflow_attribution names are never authors. Details: docs/architecture/mcp-tool-reference.md#get_claim"
    )]
    async fn get_claim(
        &self,
        Parameters(params): Parameters<GetClaimParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::claims::get_claim(self, viewer, params).await
    }

    #[tool(
        description = "Read the FROZEN plan of one hierarchical workflow generation by its workflows-table id, as the caller. Returns the row (canonical_name, generation, goal, parent_id, truth_value, retired, submitter, owner_group_id: the group that owns this generation, outside the digest) and every executes target of THIS generation in plan_index order: plan_index, level, claim_id, content, phase, content_hash, content_hash_ok, visibility, owner_group_id, truth_value, is_current and heads_diverged (an evolve_step happened). Integrity counts: hidden_count (targets you cannot read), unindexed_edges, plan_index_gaps, duplicate_plan_indices and retracted_edges. digest_echo (wfd1) is present only when every count is zero; it is informational and does not prove the plan complete. chain_order lists the plan's level-2 step ids in step_follows chain order: the order find_workflow lists them in and the outcome reports' step_index counts, so chain_order[i] is step i there. It is outside the digest: not digested, not attested, and items stay in plan_index order. It differs from the items when add_step inserted a step (unindexed: listed at its slot, not an item) or a writer rewrote a plan_index or step_follows edge. When the step_follows pairs fork or cycle it falls back to stored plan_index order; a step you cannot read splits the chain; and it is not cut at a hidden item. When no executes edge you see has a plan_index and you can read a live target, items is empty and reconstructed holds an order read from the phase_follows, step_follows and decomposes_to edges: resolved, items (no plan_index; order_established=false on operations whose order is not recorded) or unresolved_reasons and no items when those edges do not fix one order, a retracted one contradicts it or a target is hidden. It is not the frozen plan, has no digest (start_workflow_run on it starts a run with wfd1 null, a report under that run is accepted, set_workflow_portability refuses to mark it) and does not prove the plan complete. It can differ from chain_order: an outcome report's step_index is the position in chain_order, not in reconstructed. Not found when no such workflow exists or you can see none of its executes edges. Details: docs/architecture/mcp-tool-reference.md#get_workflow_plan"
    )]
    async fn get_workflow_plan(
        &self,
        Parameters(params): Parameters<crate::types::GetWorkflowPlanParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::workflow_plan::get_workflow_plan(self, viewer, params).await
    }

    #[tool(
        description = "Start a run of a hierarchical workflow: lock one generation and get its frozen plan. Give workflow_id or canonical_name (its live head). Returns run_id, workflow_id, generation, wfd1 and plan (get_workflow_plan's payload). wfd1 is null when the plan has no digest (a nonzero integrity count, or a plan read only as reconstructed): the run still starts and locks the generation, but no plan digest. Pass run_id to report_hierarchical_outcome, which then refuses another generation. The run is visible only to you. With portability set (e.g. \"portable\"), a generation the filter does not admit is refused and no run starts; an older generation is never substituted. This is the authoritative portability check: a marker counts only while the plan you would lock has the wfd1 stored with it, so a plan edited since it was marked (add_step, delete_step, a re-pointing cascade) is unmarked (host-bound) here, even where a finder still lists it as marked."
    )]
    async fn start_workflow_run(
        &self,
        Parameters(params): Parameters<crate::types::StartWorkflowRunParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::workflow_run::start_workflow_run(self, viewer, params).await
    }

    #[tool(
        description = "Resolve an abbreviated id (the 8-hex form prose cites, e.g. 30d8b667; 8 to 32 hex digits, hyphens and case ignored) to the records whose ids start with it: claims, or with kind edges, papers, evidence, runs or analyses. Returns {prefix, matches: [{id, content (first 300 characters), content_truncated, is_current}], ambiguous, truncated}, in id order. Only records you may read match: a prefix naming only hidden ones returns no match, exactly like one naming nothing."
    )]
    async fn resolve_claim_id_prefix(
        &self,
        Parameters(params): Parameters<crate::types::ResolveClaimIdPrefixParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::claim_ids::resolve_claim_id_prefix(self, viewer, params).await
    }

    #[tool(
        description = "Resolve an external id (scheme and id, e.g. doi 10.1000/x, orcid, remote-epigraph) to the claims, edges and papers whose properties.external declares it. Returns {scheme, id, matches: [{kind, id, version, is_current}], ambiguous, truncated}: current holders (one per owner group) first, then retired records of its lineage. Records you cannot read are absent, so a hidden id answers exactly like an unknown one."
    )]
    async fn resolve_external_id(
        &self,
        Parameters(params): Parameters<crate::types::ResolveExternalIdParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::claim_ids::resolve_external_id(self, viewer, params).await
    }

    #[tool(
        description = "Lint a claim's text for claim-id citations not wired as edges. Extracts every full uuid and standalone 8-hex token (distinct, first appearance first, at most 100; longer hex runs such as commit shas are not citations), resolves each to the claims you may read and classifies it: wired (shares a live edge with this claim, any direction or relationship), unwired (names exactly one other claim, no edge), ambiguous (several claims, none wired), unresolved (none you can read), self (only this claim). A 4-letter hex word after an id (`30d8b667-face`) is retried without it when the longer prefix names nothing; the written form is then in `cited_as`. Returns {claim_id, citations: [{token, status, matches, cited_as?}], unwired, tokens_truncated}. Read-only. A claim you cannot read is reported as not found."
    )]
    async fn lint_claim_id_citations(
        &self,
        Parameters(params): Parameters<crate::types::LintClaimIdCitationsParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::claim_ids::lint_claim_id_citations(self, viewer, params).await
    }

    #[tool(
        description = "Verify a claim's Ed25519 signature and BLAKE3 content hash: reports whether the claim has been tampered with. The signature is checked against the claim's SIGNER (claims.signer_id), not its author, so a claim written through MCP and signed by the server verifies (signed=true, signature_valid=true) whoever authored it; no stored signature reports signed=false. Only a key ADMITTED when the claim was created verifies: an attested agent_keys row (signing, identity-legacy) of the signer or author whose status and window admit created_at, or the signer's agents.public_key when no agent_keys row carries it and its key_kind is ed25519. A revoked, pending, out-of-window or seed-derived key verifies nothing (signed=true, signature_valid=false: a refused key, not tampering). key_bound says whether the verifying key is an attested key of the claim's AUTHOR valid at creation; key_kind names it (signing, identity-legacy, unattested; null when nothing verifies). signature_scheme is v1 (the digest tagged as a claim) or legacy (the bare digest); null when nothing verifies. A claim authored over HTTP and signed by the server reports key_bound=false. An identity-legacy key is derived from public inputs, so a signature under it is forgeable even when bound. key_bound covers only blake3(content): the signature names no author or date, so a direct database write can copy a bound signature onto another row with the same content. Details: docs/architecture/mcp-tool-reference.md#verify_claim"
    )]
    async fn verify_claim(
        &self,
        Parameters(params): Parameters<VerifyClaimParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::claims::verify_claim(self, viewer, params).await
    }

    #[tool(
        description = "Add new evidence to an existing claim and run a Dempster-Shafer belief update. Returns before/after truth, pignistic_before (cached BetP before the call) and mass_function_id: this call's BBA, for retract_bba (which never restores truth_value). ATOMIC: the evidence row, its BBA, the truth_value update and any label merge commit together or not at all; a failed belief update returns an error naming the step (e.g. `assign_claim: ...`) and writes nothing, so re-submitting the same evidence_data once the cause is fixed is safe. On a claim you can write, evidence_owner=\"claim_owner\", truth_written=true and cache_written=true. On a PUBLIC claim the calling agent cannot write, the evidence and BBA are your group's and public, the cached belief is recombined over every writer's BBAs through an audited path when the cache carries binary_truth or there is none (else cache_written=false and a warning), truth_value is not written (truth_written=false, evidence_owner=\"writer\"), and a call with labels is refused with nothing written. LABELS take update_labels' ownership rule on every transport: a call with labels needs writer or admin membership in the group that owns the claim (or its operator-team label grant, or claims:admin over HTTP), so a writer of the owning group labels a colleague's claim, and an author outside that group is refused (data.rule=\"not_claim_writer\") with nothing written. A group-private claim you cannot read is not found; one you can read but not write is refused. A SEALED claim takes evidence WITHOUT text: leave out evidence_data, source_url and labels (each is refused there, EVS01, nothing written); evidence_type, supports, strength and a submission_id (a UUID you choose; required there) move truth_value as on any claim you write, and evidence_id is null. A retry reuses its submission_id and is refused as already recorded; a new observation takes a new one. Requires scope evidence:write over HTTP, for the evidence, its BBA and the cached belief. Labels need claims:write as well (without it a call with labels is refused, nothing written), and so does truth_value (without it the evidence is stored, truth_written=false and a warning says so). Details: docs/architecture/mcp-tool-reference.md#update_with_evidence"
    )]
    async fn update_with_evidence(
        &self,
        Parameters(params): Parameters<UpdateWithEvidenceParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::claims::update_with_evidence(self, viewer, params, auth).await
    }

    #[tool(
        description = "Create a new claim that supersedes an existing one: the old claim's is_current flips to false and the new claim's supersedes points at it. THE NEW CLAIM IS CREDITED TO ITS WRITER (agent_id = the calling agent; on a claims:admin borrow the caller, never this server's agent) and stays in the old claim's owner group; the old claim keeps its author. NEW CLAIM INHERITS THE OLD CLAIM'S LABELS, except near-duplicate; properties are not carried. WHO MAY: scope claims:write and WRITE the group that owns the claim (authorship is not enough), or claims:admin. A claim you cannot read is reported as not found; one you can read but may not retire is refused with data.error=\"not_owner\", data.rule=\"not_claim_writer\" and nothing written. The retirement and the new claim commit together under the caller's own authority; a claims:admin caller on a claim it does not write borrows this server's agent's authority only while its token's client record still grants claims:admin (otherwise ADM02, nothing written); if the database refuses that agent's write to the claim's group too, the call is refused with data.error=\"borrow_server_cannot_write_group\" and nothing written (use an agent that writes the group, or the operator's custodial-supersede). The cascade onto other writers' edges and BBAs is administrative: cascade.status=\"deferred\", applied by the replay timer. dependents lists each current claim the retired claim supports or corroborates that you can read, through an edge you can read, read before the cascade; belief_cascade.targets names only those the cascade repairs. Use mark_duplicate to mark a duplicate WITHOUT creating a new claim. Details: docs/architecture/mcp-tool-reference.md#supersede_claim"
    )]
    async fn supersede_claim(
        &self,
        Parameters(params): Parameters<crate::types::SupersedeClaimParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::supersede::supersede_claim(self, viewer, params, auth).await
    }

    #[tool(
        description = "Mark a claim as a duplicate of a CURRENT canonical claim WITHOUT creating a new claim: the duplicate gets supersedes and is_current=false plus a same_as identity edge to the canonical (properties.dedup records this tool, the rule and your reason); the canonical's row is untouched. A duplicate that is already retired (superseded, retracted or deprecated) is refused, nothing written. A mark can be undone: unmark_duplicate (or HTTP POST /api/v1/claims/:id/undedup) on a server holding the maintenance connection; request servers refuse it, and there an operator runs the `unmark_duplicate` CLI on the maintenance DSN. Undoing a mark therefore takes an operator: mark only what you are sure of. For two claims that should BOTH stay current use link_epistemic (SAME_MEANING_AS or corroborates). WHO MAY: claims:write and WRITE access to the groups that own the duplicate and the canonical (authorship is not enough), or claims:admin (acting with this server's agent's authority only while the token's client record still grants claims:admin; else ADM02, nothing written). An unreadable claim is not found; a readable duplicate you may not retire is refused with data.error=\"not_owner\", data.rule=\"not_claim_writer\". The cascade is reported as cascade.status=\"deferred\" (the replay timer applies it): the duplicate's edges move to the canonical, except the edges that record the duplicate itself, which stay on it: an agent's authorship of it, a supersede act edge, retracted edges, lineage (supersedes, in any case) edges, the same_as identity edge, the document ingest's own edges, and a non-public duplicate's executes edges; an edge the canonical already has is retracted instead of moved, and edge-keyed mass functions move with their edges. Use POST /api/v1/claims/:id/dedup for audit-trail provenance. Details: docs/architecture/mcp-tool-reference.md#mark_duplicate"
    )]
    async fn mark_duplicate(
        &self,
        Parameters(params): Parameters<crate::types::MarkDuplicateParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::supersede::mark_duplicate(self, viewer, params, auth).await
    }

    #[tool(
        description = "Retire a claim as RETRACTED by a current claim (retracted_by); no new content, no supersedes. Records retired_kind=retraction and a retracted_by edge with your reason. A retraction RETIRES the claim, so it needs claims:write and ADMIN membership in the group that owns it (a writer of that group is refused with data.error=\"not_owner\", data.rule=\"not_claim_admin\", nothing written), or claims:admin through the audited admin path. Details: docs/architecture/mcp-tool-reference.md#retract_claim"
    )]
    async fn retract_claim(
        &self,
        Parameters(params): Parameters<crate::types::RetractClaimParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::supersede::retract_claim(self, viewer, params, auth).await
    }

    #[tool(
        description = "Reverse a mark_duplicate: the claim is current again (supersedes cleared, re-embedded best-effort), its same_as identity edge is retracted, and the dedup's repair is undone from the record the repair kept (edges re-pointed back onto it, its mass functions returned with their old ownership, edges and mass functions the repair retracted or deleted restored, frame bindings it added to the canonical removed); both claims' belief is then re-derived. Rows a later write has changed are left as they are and counted as drifted. WHO MAY: as mark_duplicate (scope claims:write, and write authority over the duplicate's AND the canonical's owning groups, or claims:admin); the caller's authority is proved on a transaction stamped with its own identity, then the act and the reversal commit together on the server's administrative connection, audited as cause \"undedup\" naming the caller. Only a claim a dedup marked (one with an in-force same_as identity edge to the claim it supersedes, and a recorded repair or a still-pending one, or a legacy fuzzy_dedup_claims mark whose edge backfill_dedup_identity_edges reconstructed: nothing to restore, reported as cascade.touched.legacy_mark) can be un-marked; anything else is refused with nothing written and the reason. A canonical superseded or consolidated since the mark is followed to its current replacement (current_canonical_id) and the duplicate is restored against it; the caller needs the same write authority over every claim of that chain as over the canonical. REQUIRES the administrative connection: an un-mark cannot be deferred to the replay, so a server without it refuses the call before writing anything."
    )]
    async fn unmark_duplicate(
        &self,
        Parameters(params): Parameters<crate::types::UnmarkDuplicateParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::supersede::unmark_duplicate(self, viewer, params, auth).await
    }

    #[tool(
        description = "Atomically add and/or remove labels on an existing claim. Idempotent. WHO MAY, on every transport and whatever the labels: the calling agent (your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write; this server's own agent on stdio) must hold writer or admin membership in the group that OWNS the claim, or the operator-team label grant there, or (HTTP) claims:admin. Authorship alone is not write authority, and being the author's operator or delegate grants nothing; anyone else is refused with data.error=\"not_owner\", data.rule=\"not_claim_writer\" and nothing written. When claims:admin is what admits you (HTTP) and the claim is owned by a group you cannot write, the write goes through the AUDITED ADMIN PATH: it records you (the admin) as principal, never the claim's author, and a security_events audit row (claims.admin_write) names you, your token, the claim and the before/after state; it requires a live claims:admin grant on your token's own client record, and is refused with nothing written otherwise. On an --allow-unauthenticated-http listener the injected context carries claims:admin but no client record, so a claim owned by a group this server cannot write is refused there (ADM02) with nothing written. The response's admin_path field says which path ran."
    )]
    async fn update_labels(
        &self,
        Parameters(params): Parameters<crate::types::UpdateLabelsParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        // Needed only for the `resolved`-label gate (issue #374); every other
        // label mutation ignores it. Same propagation as `resolve_backlog_item`.
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        // Viewer acquired HERE, not inside the tool module. `tool_viewer_coverage`'s
        // `viewer_acquisition_lives_in_server_rs_not_in_the_tool_modules` asserts
        // `request_viewer(` appears under src/tools/ only in viewer.rs, and the
        // sibling partition test reads THIS file to decide which tools derive a
        // viewer — so acquiring it in the tool body would make that register
        // silently wrong about this tool rather than merely unscoped.
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::claims::update_labels(self, viewer, params, auth).await
    }

    #[tool(
        description = "Make team or private claims PUBLIC (readable by every authenticated agent). PREVIEWS by default: only dry_run: false changes anything. Only a registered PERSON, signed in as themselves, who is a live ADMIN of each claim's owning group may do this; every agent is refused, whatever memberships it holds. Refused too: a claim that is sealed (encrypted) or carries sealed evidence, versions or edges, and a proposal nobody has accepted. All or nothing: if any claim is refused or not found, nothing changes and the error lists each one. The claims' unpinned evidence and reasoning traces become public with them, and edges between claims that are now public become public too. So do the names of their authors, as recorded by the ingest (`authors` lists them; Details: docs/architecture/mcp-tool-reference.md#publicize_claims). An edge someone declared group-only, and evidence an operator hid, stay as they were. Requires a reason, recorded with your identity in a claim.publicized audit event. Instead of claim_ids, a selection {root, edge_types, direction, max_depth} publishes a root and what it decomposes_to and supports (by default): every claim reached that you may publish goes with it, and every one you may not is a boundary, listed with its reason, left untouched and not walked through. A WORKFLOW whose claims you publish stays in its group unless you name it in workflow_ids; workflows lists each one that was published or left, with why. Returns {results: [{claim_id, outcome: publicized | already_public}], changed, next_step, undo: {to, claim_ids}, revisions_left_behind, workflows}, and for a selection or a dry run {dry_run, plan}."
    )]
    async fn publicize_claims(
        &self,
        Parameters(params): Parameters<PublicizeClaimsParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::visibility::publicize_claims(self, viewer, params, auth).await
    }

    #[tool(
        description = "Move PRIVATE claims (owned by your home group: your personal group, or your operator's) into a team you write, so the team's members can read them, with their saved revisions (hull: false: without). PREVIEWS by default: only dry_run: false changes anything. Visibility stays group-only; publicize_claims publishes. Only a registered PERSON, signed in as themselves, with their own live writer or admin membership of the home group (whoever wrote each claim) and of the team; every agent is refused. Refused too: public and team claims, sealed ones (or with sealed evidence, versions or edges), rejected proposals, and a share that would take the claim from someone who reads your home group but not the team. All or nothing, and audited (claim.shared_with_team, with your reason). Evidence and traces move with the claims. So do their authors' names, as recorded by the ingest (`authors` lists them; Details: docs/architecture/mcp-tool-reference.md#publicize_claims). WARNING: the team will be able to read the EARLIER VALUES of everything shared (what each edit replaced), not only the current text. Earlier versions are included by default; hull: false leaves them out, and the shared claims' own old values are still readable then. Undoing the share ends that access. Tell the person this before you send dry_run: false. Instead of claim_ids, a selection {root, edge_types, direction, max_depth} shares a root and what it decomposes_to and supports (by default): every claim reached that you may share moves with it, and every one you may not is a boundary, listed with its reason, left untouched and not walked through. A WORKFLOW: workflow_id shares a whole hierarchical workflow (every generation's row, its edges and every plan claim) or nothing; claims shared the other two ways take their workflow's row along once the team can read its whole plan, and workflows lists each row that moved or stayed, with why. Returns {results: [{claim_id, outcome: shared, revision_of}], changed, next_step, undo: {to, claim_ids, workflow_ids}, revisions_left_behind, workflows}, and for a selection or a dry run {dry_run, plan}."
    )]
    async fn share_claims_with_team(
        &self,
        Parameters(params): Parameters<ShareClaimsWithTeamParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::visibility::share_claims_with_team(self, viewer, params, auth).await
    }

    #[tool(
        description = "Narrow YOUR claims (yours, or an agent's you operate), or undo YOUR OWN share or publicize of someone else's: to: \"group\" takes PUBLIC claims back to their owning group (you must be a live member of it), to: \"private\" takes TEAM claims back to your home group. A person only; undoing a share or publicize needs a registered person's own sign-in. Allowed only when no current reader loses the claims (yours only), or inside the undo window of your OWN publicize_claims or share_claims_with_team of them while nobody outside the narrower audience has built on them; else refused SHR11 or SHR13 and nothing changes. A workflow your share moved goes back with its claims (workflow_ids: name it); a public one stays public, and `workflows` lists it. Documents and author names your act had opened go back too unless something else relies on them; dry_run: true without a reason lists them and changes nothing (default: acts, and needs a reason). All or nothing; audited. Details: docs/architecture/mcp-tool-reference.md#narrow_claims"
    )]
    async fn narrow_claims(
        &self,
        Parameters(params): Parameters<NarrowClaimsParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::visibility::narrow_claims(self, viewer, params, auth).await
    }

    #[tool(
        description = "Set where claim writes go when they name no visibility (submit_claim, memorize, batch_submit_claims, ingest_document*): a team (group_id; one you, or your human operator, may write), private (private: true; your home group, ahead of your human's default team and of the only-team fallback), or neither (omit both: clear, inherit your human's default). With no default, a write goes to your human's default, else your only team, else private. Your operated agents use your default when they have none of their own. A live human operator may set the default of an agent it operates (agent_id; a live, not retired, operator link). An explicit visibility on a write always wins. Audited (agent.default_group_set). Returns {agent_id, default_group_id, default_private, set_by: self | operator, writable_teams: [{group_id, via: own | operator}]}."
    )]
    async fn set_default_group(
        &self,
        Parameters(params): Parameters<SetDefaultGroupParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::visibility::set_default_group(self, viewer, params, auth).await
    }

    #[tool(
        description = "Set whether YOUR name is shown to everyone (you must be a person signing in as yourself; an agent acting for one, or a service, is refused). visibility \"public\": your name is shown to everyone. \"group\": only to people who share a team or community with you, and to anyone who can read a claim you, or one of your agents while bound to you, filed. If you, or an agent while bound to you, made a PUBLIC assertion (a claim, a challenge, an assessment of a claim or a document ingest), or countersigned an authorship of a public paper, your name is shown to everyone whatever this says: named_to_everyone in the answer tells you; a countersigned authorship of a group paper shows it to that paper's readers. Your id is always shown, and every claim stays traceable to you. Audited (agent.profile_visibility_set). Returns {agent_id, previous, profile_visibility, named_to_everyone}."
    )]
    async fn set_profile_visibility(
        &self,
        Parameters(params): Parameters<SetProfileVisibilityParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::visibility::set_profile_visibility(self, viewer, params, auth).await
    }

    #[tool(
        description = "Create a private TEAM group (keyless: membership is the boundary, nothing is encrypted) that you administer. Only a Person signed in as themselves (a registered human operator's own token) may; an agent acting for one is refused. You become its one admin; add people with invite_to_group, and each joins only when they accept. A name you already use for one of your active team groups is refused. Requires scope groups:write. Audited (group.team_created). Returns {group_id, did_key, display_name, role: admin}."
    )]
    async fn create_team_group(
        &self,
        Parameters(params): Parameters<crate::types::CreateTeamGroupParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::team_groups::create_team_group(self, viewer, params, auth).await
    }

    #[tool(
        description = "List your groups and the invitations waiting for you. groups: every group you hold a live membership of (personal, team, community), with your highest role and whether it is invitable (an active team group made with create_team_group; one the operator made takes no invitations). invitations: pending invitations addressed to you (invitation_id, group, role, who invited you, their note); answer each with accept_group_invitation or decline_group_invitation. Shows nothing about anyone else's memberships or invitations. Requires scope groups:read. Returns {groups: [{group_id, display_name, kind, status, role, created_by, invitable}], invitations: [{invitation_id, group_id, display_name, role, invited_by, reason, created_at}]}."
    )]
    async fn list_my_groups(
        &self,
        Parameters(params): Parameters<crate::types::ListMyGroupsParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::team_groups::list_my_groups(self, viewer, params, auth).await
    }

    #[tool(
        description = "Invite a Person into a team group you administer, at reader (default), writer or admin. This places NO ONE: the membership goes live only if the invitee accepts (accept_group_invitation); until then they read nothing of the group. Only a live admin of an active team group made with create_team_group may invite (not one the operator made), and only a Person signed in as themselves. Name the invitee by their own agent id (not an agent they operate): any agent but a role's node or a system identity can be invited, but only a registered Person can accept, so an invitation to anyone else is never answered. The invitee must not already be a member or have a pending invitation to the group. Once accepted, the invitee's own live-linked agents also read the group, and write in it at writer or admin. A group you are not a member of is reported as not found. Requires scope groups:write. Audited (group.invitation_created). Returns {invitation_id, group_id, agent_id, role, status: pending}."
    )]
    async fn invite_to_group(
        &self,
        Parameters(params): Parameters<crate::types::InviteToGroupParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::team_groups::invite_to_group(self, viewer, params, auth).await
    }

    #[tool(
        description = "Accept an invitation addressed to you: your membership of the group goes live now, at the invited role, and the agents you operate (live links) then read the group too, and write in it at writer or admin. Only the invited Person, signed in as themselves, may accept; an agent acting for them is refused, because joining a group with other people is their own decision. Refused once the invitation was accepted or declined, or if the admin who sent it is no longer an admin of the group (ask a current admin to invite you again). An invitation not addressed to you is reported as not found. Requires scope groups:write. Audited (group.member_added). Returns {invitation_id, group_id, membership_id, role, status: accepted}."
    )]
    async fn accept_group_invitation(
        &self,
        Parameters(params): Parameters<crate::types::AcceptGroupInvitationParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::team_groups::accept_group_invitation(self, viewer, params, auth).await
    }

    #[tool(
        description = "Decline an invitation addressed to you: no membership is written, and the admin may invite you again later. Refused once the invitation was already answered. An invitation not addressed to you is reported as not found. Requires scope groups:write. Audited (group.invitation_declined). Returns {invitation_id, group_id, status: declined}."
    )]
    async fn decline_group_invitation(
        &self,
        Parameters(params): Parameters<crate::types::DeclineGroupInvitationParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::team_groups::decline_group_invitation(self, viewer, params, auth).await
    }

    #[tool(
        description = "Retire a backlog claim in one call. Submits a resolution claim through the submit_claim pipeline (content prefixed 'Resolves <original_id>: ', labeled ['resolved']), then adds the labels 'resolved' and 'scan-pending' to the original (keeping 'backlog'; the original stays current and is not superseded). Optional basis_claim_ids: the claims that justified the closure, each recorded as a `basis -justifies-> resolution` edge so a later retraction of a basis can be reverse-queried to find the closures resting on it (nothing is reopened automatically). Returns {resolution_claim_id, original_id, original_labels, basis_claim_ids, basis_edge_ids}. All-or-nothing on the write authority of the calling agent (your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write; this server's own agent on stdio): the resolution claim, its edges and the original's labels commit together, or nothing is written and a retry is safe. WHO MAY: writer or admin membership in the group that owns the original (or its operator-team label grant); authorship alone is not write authority. Anyone else is refused with data.error=\"not_owner\", data.rule=\"not_claim_writer\", unless your token holds a live claims:admin grant: then the resolution claim is still yours, in your own group, and only the original's labels are written through the audited admin path. Only the resolution claim's embedding runs after commit, best-effort. LIFECYCLE: resolved -> scan-pending -> observed:yes|partial|no. 'scan-pending' means the fix has not yet been checked against the running system; a later check outside this call replaces it via update_labels with observed:yes (it took effect), observed:partial or observed:no, and observed:no files a new backlog item. 'resolved' stays in every state, so open-backlog queries (exclude_labels=['resolved']) are unaffected. Details: docs/architecture/mcp-tool-reference.md#resolve_backlog_item"
    )]
    async fn resolve_backlog_item(
        &self,
        Parameters(params): Parameters<crate::types::ResolveBacklogItemParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        // For HTTP callers `call_tool` copies the AuthContext into
        // `context.extensions` so admin-scope holders can bypass the
        // agent-equality ownership check. For stdio (no auth context)
        // we pass `None` and the handler falls back to agent-equality
        // against the server's own signer agent.
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::claims::resolve_backlog_item(self, viewer, params, auth).await
    }

    #[tool(
        description = "Report a bug to the platform operators, whether or not you can read their backlog. WRITE-ONLY: the report is filed as ONE claim authored by you (your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write; this server's own agent on stdio), owned by the instance's bug-intake group and visible only to that group, so you cannot read it back with get_claim, recall or any query; list_my_bug_reports shows your own reports and their labels. Labels: backlog, bug-report, intake, plus severity:<x> and component:<x> when given (triage decides everything after that). The answer is always {claim_id, submitted_at} and nothing else: there is no dedup, no similarity check and no hint about other reports, so filing something already reported is harmless. Refused with nothing written when the instance has no intake configured, when you are not an agent bound to a human operator (or are a system agent), when the title or description is empty or a field is too long (title 200 characters, description and repro 20480 bytes, evidence 51200 bytes), or when you have filed too many reports in the last hour or day. Never put secrets in a report."
    )]
    async fn submit_bug_report(
        &self,
        Parameters(params): Parameters<crate::types::SubmitBugReportParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::bug_report::submit_bug_report(self, viewer, params, auth).await
    }

    #[tool(
        description = "List the bug reports YOU filed with submit_bug_report, newest first: claim_id, title, submitted_at, the report's current labels (how triage has classified it so far), resolved and is_current. Only your own reports filed through the intake are listed, never anything else in the intake group. A report the operators moved out of the intake group (or one filed under an earlier intake group) stays listed, but shows only the title and labels you filed it with; its resolved and is_current are null. Refused on a listener with no authenticated principal. limit defaults to 50, at most 200."
    )]
    async fn list_my_bug_reports(
        &self,
        Parameters(params): Parameters<crate::types::ListMyBugReportsParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::bug_report::list_my_bug_reports(self, viewer, params, auth).await
    }

    // ── Rulings Docket (5 tools, backlog 3ed8be55) ──

    #[tool(
        description = "List Rulings Docket items newest first, each with its status, its dossier and its current ruling. A docket item is a current claim you can read, not labelled operator-ruling or decision-record (records are never items), that carries docket, or both decision and backlog, or decision-needed or graph_conflict, or has a dossier or a ruling you can read; a claim labelled decision alone is a record of a decision already taken until a dossier or a ruling puts it on the docket. status filters the page: open (the default: no ruling yet and not labelled resolved), ruled (the current ruling's choice is anything but `moot`), moot (the current ruling's choice is `moot`), resolved (no ruling, but the item is labelled resolved: answered by work) or all; label (decision, decision-needed or graph_conflict) keeps only the items that also carry it (absent: every item). Returns {items: [{item_id, content, labels, agent_id, created_at, status, dossier_claim_id, dossier, current_ruling, ruling_count}], next_cursor}: dossier is the item's newest dossier, current_ruling the newest ruling by ruled_at. limit defaults to 20, at most 100; pass next_cursor back unchanged as after for the next page (null on the last page). Only group-visibility rulings and dossiers you can read count toward status, dossier and ruling_count. Read-only (claims:read). Use docket_item for one item's full history of rulings and dossiers; to add to the docket use docket_file_item_with_dossier (a new decision) or docket_put_dossier (an existing item)."
    )]
    async fn docket_list(
        &self,
        Parameters(params): Parameters<crate::types::DocketListParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::docket::docket_list(self, viewer, params).await
    }

    #[tool(
        description = "Read one Rulings Docket item with its full history: every ruling (current first) and every dossier (newest first). Returns {item, rulings, dossiers}: item is the docket_list row (item_id, content, labels, agent_id, created_at, status, dossier_claim_id, dossier, current_ruling, ruling_count); each ruling is {claim_id, item_id, choice, note, ruled_at, author_agent_id, owner_group_id, created_at, is_current}; each dossier entry is {claim_id, created_at, dossier}, the dossier holding question, background (with the stakes and evidence ids folded in), options (key, label, consequence, effort, follow_up), recommendation and cluster. The current ruling is the newest by ruled_at; status is moot when the current choice is `moot`, ruled with any other current ruling, and with no ruling resolved when the item is labelled resolved, else open. Only group-visibility rulings and dossiers you can read are shown. A malformed item_id is refused as invalid params, and an item that is absent, not visible to you, superseded or not a docket item (as docket_list defines it: an operator-ruling or decision-record claim, or a decision-only claim with no dossier or ruling you can read) is answered not found. Read-only (claims:read). Use docket_list to find items, and read the item here before docket_put_dossier to see what is already filed."
    )]
    async fn docket_item(
        &self,
        Parameters(params): Parameters<crate::types::DocketItemParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::docket::docket_item(self, viewer, params).await
    }

    #[tool(
        description = "File a new decision item on the Rulings Docket together with its complete dossier, in one transaction. Use it when the decision is not on the docket yet; to give an item already on the docket a dossier (or a revised one) use docket_put_dossier instead. The item is a claim labelled `decision` and `backlog` (which makes it a docket item) whose text is item (1 to 20000 bytes). The dossier must be complete: a non-blank question, background and stakes; at least two options with unique keys, each with a non-blank label, consequence, effort and follow_up; a recommendation whose option_key names one of the options, with a non-blank rationale; and 1 to 50 evidence claim ids, each a claim you can read (an id you cannot read is refused as not found); cluster is optional. Stakes and evidence are stored in the dossier's background, so the docket shows them. group_id must be a TEAM group you write (a live writer or admin membership, yours or your human's); a personal group is refused. The team owns the item and the dossier, and you are their author. Needs claims:write. Returns {item_id, item_was_created, dossier_claim_id, dossier_was_created}. Re-filing the same item text answers the item you already filed while it is still a current docket item owned by that team, and is refused otherwise. Nothing is written on any refusal. Filing never rules the item: the operator rules with docket_record_ruling."
    )]
    async fn docket_file_item_with_dossier(
        &self,
        Parameters(params): Parameters<crate::types::DocketFileItemWithDossierParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::docket::docket_file_item_with_dossier(self, viewer, params, auth).await
    }

    #[tool(
        description = "File a complete dossier for an existing decision claim. Use it to give a current claim you can read that is labelled decision, decision-needed, graph_conflict or docket, and not operator-ruling, its first dossier or a revised one. The dossier puts the claim on the Rulings Docket: a claim labelled decision alone is not listed until it has a dossier (a decision-record claim never is). No label is ever written on the claim. To put a new decision on the docket use docket_file_item_with_dossier instead. The dossier must be complete: a non-blank question, background and stakes; at least two options with unique keys, each with a non-blank label, consequence, effort and follow_up; a recommendation whose option_key names one of the options, with a non-blank rationale; and 1 to 50 evidence claim ids, each a claim you can read (an id you cannot read is refused as not found); cluster is optional (a conflict-cluster key, for a graph_conflict item). Stakes and evidence are stored in the dossier's background. A changed dossier is a new claim and the newest dossier is the item's dossier; re-sending an identical one answers the one you filed (was_created false). group_id must be a TEAM group you write (a live writer or admin membership, yours or your human's); a personal group is refused. The team owns the dossier and you are its author. Needs claims:write. Returns {dossier_claim_id, was_created}. Nothing is written on any refusal. A dossier never rules the item: the operator rules with docket_record_ruling."
    )]
    async fn docket_put_dossier(
        &self,
        Parameters(params): Parameters<crate::types::DocketPutDossierParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::docket::docket_put_dossier(self, viewer, params, auth).await
    }

    #[tool(
        description = "Record the human operator's ruling on a Rulings Docket item (a docket item as docket_list defines it; any other claim is refused as invalid params), operator-only: agents are refused and file items and dossiers instead. It refuses, with nothing written, every caller that is not a registered human operator signed in as themselves with their own undelegated human token: an agent client's token (even one naming the operator), a delegated run token, a stdio session, an operated or service agent, and a human who is not a registered operator. Agents do not rule: put the decision on the docket with docket_file_item_with_dossier or docket_put_dossier and leave the ruling to the operator. In a session signed in as the operator, record only the choice the operator stated. choice is 1 to 200 characters, usually a dossier option key; the choice `moot` makes the item moot, any other choice makes it ruled. note is at most 20000 bytes. ruled_at is the server's clock. The newest ruling is the item's current one, so a later ruling replaces an earlier one. group_id must be a TEAM group the operator writes; a personal group is refused. The team owns the ruling and the operator is its author. Needs claims:write. Returns {ruling: {claim_id, item_id, choice, note, ruled_at, author_agent_id, owner_group_id, created_at, is_current}, was_created}. Re-sending the current ruling answers it (was_created false); repeating an older ruling that a later one superseded is refused: add to the note to record it again."
    )]
    async fn docket_record_ruling(
        &self,
        Parameters(params): Parameters<crate::types::DocketRecordRulingParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::docket::docket_record_ruling(self, viewer, params, auth).await
    }

    #[tool(
        description = "Patch a claim atomically (trace_id, properties JSONB merge, label add/remove). A patch made with a token (HTTP) leaves a provenance_log row holding each changed field's value before and after; a stdio call has no token and leaves none. If that row is refused the patch is kept without it; REST PATCH /api/v1/claims/:id leaves the same row and refuses the patch when the row is refused. WHO MAY, on every transport: the whole patch needs control of the group that OWNS the claim (a writer or admin of it; authorship alone is not write authority; a labels-only patch is also admitted by the operator-team label grant), or claims:admin over HTTP; anyone else is refused with data.error=\"not_owner\", data.rule=\"not_claim_writer\" and nothing written. All-or-nothing: the whole patch lands or nothing does. A claim you cannot read is reported as not found. A claim owned by a group the calling agent (your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write; this server's own agent on stdio) cannot write (another agent's claim) is refused with nothing written. With a claims:admin token (HTTP) a claim owned by a group you cannot write is written through the AUDITED ADMIN PATH instead: the write records you (the admin) as principal, never the claim's author, and a security_events audit row (claims.admin_write) names you, your token, the claim and the before/after state; it requires a live claims:admin grant on your token's own client record, and is refused with nothing written otherwise. On an --allow-unauthenticated-http listener the injected context carries claims:admin but no client record, so a claim owned by a group this server cannot write is refused there (ADM02) with nothing written. The response's admin_path field says which path ran."
    )]
    async fn patch_claim(
        &self,
        Parameters(params): Parameters<crate::types::PatchClaimParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        // See `update_labels` — `add_labels`/`remove_labels` reach the same gate,
        // and the viewer is acquired here for the same register reason.
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::claims::patch_claim(self, viewer, params, auth).await
    }

    // ── Provenance (3 tools) ──

    #[tool(
        description = "Get the provenance lineage for a claim. shape=\"bundle\" (default): all ancestor claims, evidence, and reasoning traces in topological order. Walks derivation edges only: supports/elaborates/decomposes_to (incoming) and supersedes (to the predecessor the claim replaced). Contradicts, refutes and cross-source corroborations are not ancestry and are not walked — use get_neighborhood for those. shape=\"chain\": the derivation chain {root, nodes (evidence first), edges, truncated, cycles}, also walking corroborates. See docs/architecture/mcp-tool-overlaps.md."
    )]
    async fn get_provenance(
        &self,
        Parameters(params): Parameters<GetProvenanceParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::provenance::get_provenance(self, viewer, params).await
    }

    #[tool(
        description = "Export one claim's provenance as a W3C PROV-O JSON-LD document (the export_provenance operator CLI's document, bounded): the claim and its ancestors as prov:Entity, one hop of supersedes predecessors, each claim's authoring agent as prov:Agent with a prov:Attribution, and the edges among them as prov:Relation with the internal relationship mapped to its PROV-O predicate (derived_from -> prov:wasDerivedFrom, supersedes -> prov:wasRevisionOf, ...). The ancestor walk follows derivation edges into a claim (derived_from, derives_from, generated, uses_evidence, supports, elaborates, decomposes_to; up to max_depth, default 5, at most 20); refutes, contradicts, corroborates and a successor's supersedes are not ancestry and are not walked. Only mapped relationships become relations: an ancestor reached over an unmapped one (supports, elaborates, decomposes_to) is an entity with its attribution and no relation, and parallel rows of one edge fact are one relation. Bounded: at most max_nodes claims (default 50, at most 200), nearest-first, and each entity's content clipped to max_content_chars (default 500, at most 4000; a clipped entity carries content_truncated and content_chars). `truncated: true` means the export is incomplete: the node cap cut it, or a claim you can read lies past max_depth (`depth_truncated: true` says it was the depth). The applied limits are echoed as `limits`. Read-only. The export holds only claims you may read: a claim you cannot read is absent from every list and its id appears nowhere in the document, even when a visible edge points at it. A root claim you cannot read is reported as not found, the same as an id that names nothing."
    )]
    async fn export_provenance_prov_o(
        &self,
        Parameters(params): Parameters<crate::types::ExportProvenanceProvOParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::prov_export::export_provenance_prov_o(self, viewer, params).await
    }

    #[tool(
        description = "DEPRECATED: use get_provenance with shape=\"chain\"; refuses from 2027-01-31. \
                       Details: docs/architecture/mcp-tool-reference.md#get_provenance"
    )]
    async fn get_provenance_chain(
        &self,
        Parameters(params): Parameters<crate::types::GetProvenanceChainParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let today = chrono::Utc::now().date_naive();
        // Resolved only if the alias still forwards today (a future runs
        // nothing until it is awaited).
        let caller = crate::tools::viewer::request_viewer(self, auth);
        tools::provenance_chain::get_provenance_chain_alias(self, today, caller, params).await
    }

    #[tool(
        description = "Query the recall audit log — which claims a recall query returned, \
                       for which agent, when. Filter by claim_id to answer 'which queries \
                       ever surfaced this claim?'. query_embedding_hash distinguishes a \
                       corpus change from an embedder change when a replayed query differs."
    )]
    async fn get_recall_events(
        &self,
        Parameters(params): Parameters<crate::types::GetRecallEventsParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::recall_events::get_recall_events(self, viewer, params).await
    }

    #[tool(
        description = "Write-path health for one agent (default: you) over the last window_days \
                       (default 7, max 365): how its submit_claim / memorize submissions were \
                       classified by the novelty gate. Returns submissions, insertions, \
                       deduplicated {content_hash, corroborated}, dedup_rate, \
                       operation_distribution {fresh, near_duplicate, duplicate_inserted, \
                       corroborated, exact_resubmit, skipped, unrecorded}, gated_insertions, \
                       near_duplicate_rate and false_create_rate (gated insertions whose nearest \
                       claim was within false_create_band [0.05, 0.30) of cosine distance; both \
                       rates over gated_insertions, null when there are none), and \
                       near_duplicate_labelled. Counted from the one edge each submission \
                       writes (AUTHORED for an insertion; CORROBORATED for a corroboration or \
                       exact resubmit, AUTHORED before that verb existed), so only submissions whose edge and claim you can read count; \
                       unrecorded counts submissions written before the classification was \
                       recorded. A submission's band and distance are measured against the \
                       nearest claim its own audience can read, never a narrower one."
    )]
    async fn memory_health_stats(
        &self,
        Parameters(params): Parameters<crate::types::MemoryHealthStatsParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::memory_health::memory_health_stats(self, viewer, params).await
    }

    #[tool(
        description = "Combine 2..=20 claims in one of three explicit modes: identity marks restatements as duplicates of a survivor, merge replaces them with one synthesized claim, abstract adds one more general claim above them. mode=identity: the sources restate survivor_claim_id; every other source is marked its duplicate exactly as mark_duplicate does (same_as edge, belief inputs pooled, edges moved by the dedup cascade) and can be un-marked with unmark_duplicate; no claim is written, and merged_content and confidence are refused. mode=merge (rewrite is accepted as merge): ONE caller-synthesized claim is written, each source is retired with a forwarding pointer and supersedes lineage (properties.merge), and the sources' live edges move onto it through the audited administrative cascade; `cascade` says applied, deferred (recorded for replay) or failed. A merge carries no belief inputs over and has no un-mark. mode=abstract: ONE more general claim is written and linked to each source by a generalizes edge with moves_belief=false; nothing is retired or moved. merge and abstract need merged_content; the server never calls an LLM. Every mode is ALL-OR-NOTHING: on any error nothing is written, retired or marked, so a retry is safe. The new claim is authored by the calling agent. A source owned by a group you cannot write, or sources spanning two owner groups, is refused permanently (sometimes as INTERNAL_ERROR); do not retry it. After a merge or identity call, a repeat fails with 'source ... is not current', which means the first call landed. An identical merged_content you already hold is returned with already_existed=true. Details: docs/architecture/mcp-tool-reference.md#consolidate_claims"
    )]
    async fn consolidate_claims(
        &self,
        Parameters(params): Parameters<crate::types::ConsolidateClaimsParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::consolidate::consolidate_claims(self, viewer, params, auth).await
    }

    #[tool(
        description = "Sweep a page of the corpus for semantic near-duplicates, clustering them \
                       with union-find and picking a survivor per cluster (highest truth, \
                       earliest wins ties). MOVED: a request-serving MCP server holds no maintenance connection, so the call is refused with nothing written (JSON-RPC -32600, data.status=moved, not retryable) and names the operator CLI that runs it on the maintenance DSN: sweep_semantic_duplicates. DRY RUN BY DEFAULT. Exact restatements are \
                       collapsed via mark_duplicate when dry_run=false; clusters that merely \
                       resemble each other are returned as merge_candidates for \
                       consolidate_claims so no wording is discarded. Resumable: pass each next_cursor back as after until it is null. The sweep sees every tenant's claims, so it also finds a duplicate that spans two groups: that cluster is held, listed in held_cross_group and not collapsed. Requires scope claims:admin over HTTP (it reads and writes across every tenant)."
    )]
    async fn sweep_semantic_duplicates(
        &self,
        Parameters(params): Parameters<crate::types::SweepSemanticDuplicatesParams>,
    ) -> Result<CallToolResult, McpError> {
        let mut session = crate::maintenance::maintenance_tool_session(
            self,
            crate::maintenance::MaintenanceTool::SweepSemanticDuplicates,
        )
        .await?;
        let acting_agent = self.server_agent_id().await?;
        tools::dedup_sweep::sweep_semantic_duplicates(&mut session, params, acting_agent).await
    }

    // ── Alternative-set candidate finder (1 tool) ──

    #[tool(
        description = "Suggest candidate alternative_of pairs: supporters of a shared target connected by a contradicts edge that are not already linked by alternative_of. Pure suggestion — operator promotes by submitting an explicit alternative_of edge. Returns ordered candidates with score = min(BetP_A, BetP_B)."
    )]
    async fn suggest_alternative_sets(
        &self,
        Parameters(params): Parameters<
            crate::tools::alternative_sets::SuggestAlternativeSetsParams,
        >,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::alternative_sets::suggest_alternative_sets(self, viewer, params).await
    }

    // ── Memory (2 tools) ──

    #[tool(
        description = "Quick-store a memory as a testimonial claim (confidence wired as an agent assessment, 0.6x). For facts you want to recall later. Tags are persisted as claim labels, queryable via `query_claims_by_label`. The claim is authored by the calling agent (your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write; this server's own agent on stdio) and owned by its personal group, or its operator's when operator-linked. A call is refused with nothing written when that personal-group membership was revoked or (HTTP) the agent has no live writable membership at all; restoring it is an operator action. All-or-nothing: the claim, its tags, evidence, trace and Dempster-Shafer belief commit together; if the belief cannot be wired nothing is written. Only the embedding is best-effort after commit. When the memory already existed the response carries deduplicated {by, existing_claim_id, inputs_applied, inputs_discarded}. content_hash: tags merge, confidence is recorded only if the existing memory had no reasoning trace, a CORROBORATED edge (not a second AUTHORED) records the repeat, and the belief does not change. novelty_gate (a near-identical current claim, possibly another agent's): no claim row is written and your evidence corroborates it (corroboration {claim_id, evidence_id}), or, when you may not attach to it, your own memory is inserted (corroboration.refused). After such an attach truth_value is null when the write succeeded but reading the existing claim back failed; do not retry. If the gate could not run, gate_skipped {reason} says so. HTTP POST /api/v1/claims runs no novelty gate. A response may carry atomicity {sentences, clause_joins, quantities, conjunct_count, note} when the text asserts several things (see screen_claim_atomicity); a warning only. Details: docs/architecture/mcp-tool-reference.md#memorize"
    )]
    async fn memorize(
        &self,
        Parameters(params): Parameters<MemorizeParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::memory::memorize(self, viewer, params, auth).await
    }

    #[tool(
        description = "Recall relevant memories using semantic search with epistemic quality scoring. theme_id / theme_label (from list_themes) PINS the candidate pool to one theme in SQL on every leg and echoes it as theme_scope; with offset it walks the theme until paging.more_available is false (min_truth / exclude_contested filter after the page, so a page can be empty while pages remain). Both are rejected with include_workflows=true. epistemic_partition=true CHANGES THE RESPONSE SHAPE: `results` is omitted and hits are grouped as confirmed / uncertain / open_question by belief_score (the value min_truth gates on), contest first, so a 0.9 claim with a live refutation lands in open_question. diversity_radius (cosine, try 0.15) drops near-copies of better-ranked hits and shrinks the page. n_total_candidates counts well-matched candidates before limit/offset, coverage_rate is the share returned, and candidate_pool_saturated=true means the true total may be higher (absent on the embedder-down lexical fallback). `results` holds current claims only, on every leg (the lexical fallback included); retired claims carry no embedding, and include_superseded=true adds `historical`, up to 10 retired claims you may read, found by lineage or lexical match. A hit with open challenges you may read carries open_challenge_count (omitted when none; it changes no score, filter or grouping; see list_challenges). See docs/architecture/mcp-tool-overlaps.md. degraded, when present, names optional reads that failed (theme_leg, succession, belief, lens, dispute, diversity, open_challenges): the page is partial. Opt-in recency_weight, retention_diagnostics and space. Details: docs/architecture/mcp-tool-reference.md#recall"
    )]
    async fn recall(
        &self,
        Parameters(params): Parameters<RecallParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::memory::recall(self, viewer, params).await
    }

    #[tool(
        description = "Semantic search over every embedded claim (paragraphs, atoms, sections, workflow steps, submit_claim / memorize claims) with batched structural context: parent paper and section, child atoms (each with truth_value and belief_score), sibling and neighbor paragraphs, CORROBORATES neighbors, and epistemic-edge neighbours (epistemic_edges: supports / refutes / contradicts / specializes / elaborates / cites, each with relationship, direction incoming|outgoing, truth_value; capped per relationship by epistemic_limit, default 4; epistemic_edges_total / _truncated give the full count). A hit with no paper omits `paper` and has `section: null`; atoms, siblings and neighbors are filled for level-2 paragraph hits only. centroid_dim=3072 is refused. diverse=true (max_themes, diversity_weight) spreads results across themes, silently falling back to flat ANN when themes are missing or cover too little; it is rejected with paper_doi_filter. epistemic_partition=true CHANGES THE RESPONSE SHAPE: `results` is omitted and hits are grouped as confirmed / uncertain / open_question by belief_score, contest first, so a 0.9 paragraph with a live refutation lands in open_question. diversity_radius (cosine, try 0.15) drops near-copies and shrinks the page. min_truth filters every retrieved candidate before the cut to limit; below_confidence_floor counts the dropped ones and insufficient_confidence=true means none cleared it. n_total_candidates counts embedded candidates with similarity >= 0.40 before the cut to limit (never text-only matches), coverage_rate is the share returned, and candidate_pool_saturated=true means the true total may be higher; all three are absent with diverse=true. group_by_parent=true puts atoms of one parent together (parent_claim_id); order only. Details: docs/architecture/mcp-tool-reference.md#recall_with_context"
    )]
    async fn recall_with_context(
        &self,
        Parameters(params): Parameters<crate::tools::recall::RecallWithContextParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::recall::recall_with_context(self, viewer, params).await
    }

    #[tool(
        description = "Read the document context of ONE claim, looked up by id: its paper, section, atoms, sibling paragraphs and epistemic edges, with belief fields. Returns {claim_id, context}, where context is exactly the block recall_with_context returns per hit (minus similarity). Use it when you already hold a claim id: searching for the claim's own text can return a near-duplicate instead, and never returns a claim that has no embedding. A claim that is absent or that you cannot read is reported as not found. Read-only; writes no recall audit row."
    )]
    async fn claim_context(
        &self,
        Parameters(params): Parameters<crate::tools::recall::ClaimContextParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::recall::claim_context(self, viewer, params).await
    }

    #[tool(
        description = "Evolve a versioned step or operation by atomically creating a new claim that supersedes or revises an existing one, sharing its step_lineage_id. Use 'supersedes' for linear refinement: the new claim records supersedes = parent and the administrative Supersede cascade (as supersede_claim runs it) carries the retired step's edges onto it; the response's `cascade` reports it (applied; deferred, for the replay timer, when this server has no maintenance connection; or failed, and replayable), with `belief_cascade`. The workflow's `executes` edge, its step chain (`step_follows` / `phase_follows`), the lineage's `revises` history and other agents' `asserts` / `AUTHORED` stay on the retired step. Use 'revises' for a concurrent branch: 'revises' retires nothing and runs no cascade. AUTHORITY: when workflows execute the parent's step lineage (retracted `executes` edges included), the caller needs workflow authority over EVERY one, as add_step does: a live writer (or admin) of its owner group, or over HTTP the audited claims:admin path; the recorded submitter, its operator and its delegates hold no authority of their own. On stdio this server's own agent must read the workflow and be a live writer of its owner group. Anyone else is refused with nothing written. Every workflow that executes the lineage is checked, including one whose `executes` edge, lineage member or row you cannot see, and a refusal over such a workflow is answered exactly as for a parent step that does not exist, never naming it. Admitted writes are audited per workflow. Details: docs/architecture/mcp-tool-reference.md#evolve_step"
    )]
    async fn evolve_step(
        &self,
        Parameters(params): Parameters<crate::tools::evolve_step::EvolveStepParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::evolve_step::evolve_step(self, viewer, params, auth).await
    }

    // ── Ingestion ──

    #[tool(
        description = "Ingest a hierarchical DocumentExtraction JSON file (thesis -> sections -> paragraphs -> atoms; the path must be inside the server's working directory). STDIO ONLY: over HTTP every call is refused before the path is read; use ingest_document_inline. Same writer and same contract as ingest_document_inline: a paper node, claims at each level, their edges, evidence, traces, embeddings and atom mass functions, authored by the calling agent and owned by its personal group (its operator's when operator-linked). SYNCHRONOUS by default (wait omitted or true): the call runs the all-or-nothing walk in the request and returns the walk's own result (claims_ingested, relationships_created, authors[], ...; `doi` is the document_key) or its error (a write-authority refusal, verbatim guard, malformed axis, a rejected row), and an error means nothing was written, the paper row included. claims_embedding_queued counts the created claims whose embedding was QUEUED (0 when this server has no embedding provider), not vectors stored (claims_embedded is a deprecated alias). If the connection drops before the answer arrives, the walk may still commit: check query_paper(document_key)'s claim_count before treating it as failed. wait: false is the fire-and-forget opt-in: a write-authority refusal is still a synchronous error with nothing written; otherwise the call returns {status: 'queued', paper_id, document_key} (no authors[]) and the walk runs in the background, where any failure reaches only the server log, so confirm it landed by query_paper(document_key)'s claim_count rising, not by the paper existing. Re-runs converge on existing nodes, so a retry is safe. source.authors[].agent_id names an existing agent, with the same rules as ingest_document_inline (one you do not speak for is pending_countersign; this server refuses to replace a name-derived author); .orcid matches on ORCID. The result may carry an atomicity warning. Details: docs/architecture/mcp-tool-reference.md#ingest_document"
    )]
    async fn ingest_document(
        &self,
        Parameters(params): Parameters<IngestDocumentParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::ingestion::ingest_document(self, viewer, params, auth).await
    }

    #[tool(
        description = "Check whether a paper has been ingested (has a processed_by edge). Returns {already_ingested, paper_id?, doi, pipeline_version, matched_pipeline_versions}. Each ingest writes one processed_by stamp per pipeline version: 'hierarchical_extraction_v2' for a whole document, and 'hierarchical_extraction_v2:ch{n}' for EACH chunk of a chunked ingest (source.metadata.chapter_index = n). With pipeline_version omitted it matches the whole-document stamp AND every ':ch{n}' stamp, and matched_pipeline_versions lists the stamps found; already_ingested=true then means AT LEAST ONE of them exists, not that every chapter was ingested, so do not skip a whole chunked document on it: compare matched_pipeline_versions with the chapters you expect, or pass an exact pipeline_version (e.g. 'hierarchical_extraction_v2:ch3') to check one chunk. A chunked document ingested by an older server may carry only its first chunk's stamp, so false for a later chunk is not proof that chunk is missing: re-running ingest_document_spine with that chunk's extraction is safe, lists its already-present paragraphs in paragraphs_deduped and only the missing ones in new_paragraph_paths, and writes the chunk's stamp (query_paper's claim_count is paper-wide and cannot answer for one chunk). Useful as a quick pre-flight read before calling ingest_document_spine. Note: with node-level dedup, already_ingested=true means the spine was previously run — it does NOT mean all atoms are present. Use ingest_document_spine to discover which paragraphs are new. The edge persists, so it cannot confirm a background (wait: false) ingest_document / ingest_document_inline of a document that was ingested or spine-ingested before; use query_paper's claim_count for that. Read-only."
    )]
    async fn check_already_ingested(
        &self,
        Parameters(params): Parameters<CheckAlreadyIngestedParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::ingestion::check_already_ingested(self, viewer, params).await
    }

    #[tool(
        description = "Ingest the structure of a document (thesis, sections and paragraphs) from a DocumentExtraction with EMPTY atoms (e.g. output of structure_source), ignoring atoms: phase 1 of the two-phase ingest flow. Returns new_paragraph_paths, the paths (e.g. 'sections[0].paragraphs[1]') of paragraphs NEW to this ingest, and paragraphs_deduped for the ones already there: atomize only the new paragraphs, then call ingest_document_inline with atoms for those paths. paragraphs_embedding_queued counts the nodes whose embedding was QUEUED (0 when this server has no embedding provider), not vectors stored (paragraphs_embedded is a deprecated alias). Idempotent PER DOCUMENT: structural nodes are keyed on (document key, title, structural path, text), so a re-run reuses this document's nodes; a different paper sharing a heading or boilerplate paragraph does NOT dedup against it. SYNCHRONOUS and all-or-nothing: the nodes are authored by the calling agent (your OAuth agent over HTTP; this server's agent on stdio) and owned by its personal group (its operator's when operator-linked); on any error, including a refusal because that agent cannot write the owning group, nothing is written and retrying is safe. It writes processed_by, so check_already_ingested is true from here on, before any atoms exist. Optional `labels` on the extraction go on every node this call writes, beside the doi: label; a node another author already wrote is reused and does not get them (converged_claims_caller_labels_withheld counts those; converged_claims_unlabelled counts reused nodes in groups you cannot write, which get no labels). source.authors[].agent_id names an existing agent and .orcid matches on ORCID, as in ingest_document_inline: give the SAME ones here and on the inline call, because a spine call without it attaches the name-derived author, which this server cannot replace afterwards. Details: docs/architecture/mcp-tool-reference.md#ingest_document_spine"
    )]
    async fn ingest_document_spine(
        &self,
        Parameters(params): Parameters<IngestDocumentSpineParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        // A viewer since batch H-b: the spine is AUTHORED as the request's
        // principal (`EpiGraphMcpFull::write_identity`), which is the viewer's.
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::ingestion::ingest_document_spine(self, viewer, params, auth).await
    }

    #[tool(
        description = "Ingest a hierarchical DocumentExtraction passed INLINE (thesis -> sections -> paragraphs -> atoms): like ingest_document, but the typed `extraction` is in the call, not a file path. Writes a paper node, claims at each level, their edges, evidence, traces, embeddings and atom mass functions, authored by the calling agent (your OAuth agent over HTTP; this server's agent on stdio) and owned by its personal group (its operator's when operator-linked). If that agent cannot write the owning group the call errors and writes nothing. SYNCHRONOUS by default (wait omitted or true): the all-or-nothing walk runs in the request and returns its result (claims_ingested, relationships_created, authors[], ...; `doi` is the document_key) or its error (verbatim guard, malformed axis, a rejected row) with nothing written. claims_embedding_queued counts embeddings QUEUED (0 when this server has no embedding provider), not vectors stored. If the connection drops first, the walk may still commit: check query_paper(document_key)'s claim_count; a retry is safe. wait: false (opt-in) returns {status: 'queued', paper_id, document_key, title} and runs the walk in the background, where a failure reaches only the server log: confirm by claim_count rising. Idempotent per document. Optional `labels` go on every claim this call writes (a `$` in one is refused). Omit source_text for AUTHORED records (no verbatim guard; one call suffices); for extracted papers run ingest_document_spine first. A paragraph or section `axis` puts atoms on a multi-valued frame, not {TRUE, FALSE}. source.authors[].agent_id names an existing agent: one you do not speak for is pending_countersign, and this server refuses to replace a name-derived author, so give spine and inline the same agent_id. .orcid matches the author on ORCID; without it a name is never matched across spellings. The result may carry an atomicity warning. Details: docs/architecture/mcp-tool-reference.md#ingest_document_inline"
    )]
    async fn ingest_document_inline(
        &self,
        Parameters(params): Parameters<IngestDocumentInlineParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::ingestion::ingest_document_inline(self, viewer, params, auth).await
    }

    #[tool(
        description = "Deterministically structure raw markdown/plaintext into a verbatim DocumentExtraction (sections + paragraphs as byte-exact source slices, source_text + spans populated, atoms EMPTY). This is for EXTRACTED source text that must be re-verified byte-for-byte; AUTHORED records (ELN entries, run summaries) need no structuring step and can call ingest_document_inline directly with source_text omitted. Fill atoms per paragraph and resubmit via ingest_document_inline. Read-only / no DB writes."
    )]
    async fn structure_source(
        &self,
        Parameters(params): Parameters<StructureSourceParams>,
    ) -> Result<CallToolResult, McpError> {
        tools::ingestion::structure_source(self, params).await
    }

    #[tool(
        description = "Create a cross-tier structural edge between two existing claims (decomposes_to, section_follows, or continues_argument), a workflow reference (executes: workflow -> step claim, repairing a dropped executes edge; invokes: workflow or step -> workflow, optional at_step; depends_on: workflow -> workflow prerequisite; related_to: symmetric see-also, one edge per unordered pair), or asserts (agent -> claim: restores a claim's attribution; only that agent or the human operating it through a live binding may write it). Endpoints are claims unless source_type / target_type say \"workflow\" (or \"agent\" for asserts). executes, invokes and depends_on refuse a cycle; executes writes from the head generation only, to a claim of the plan's lineage or a step owned by a group the caller is a live writer of. A reference touching a group-private workflow takes that group's tenancy, so you must write that group. A workflow source needs workflow authority as add_step does (a step source of invokes: over every workflow executing it). Between public ends it is its source end's group's; you must write that group. None of these move belief. Idempotent on (source, target, relationship), and for related_to on the unordered pair: a re-run returns the edge_id with created=false. All-or-nothing as the calling agent: an edge touching a group-private claim you cannot read is not found, and one whose group you cannot write is refused with nothing written. Requires scope edges:write over HTTP, and claims:write as well when either end is a workflow (refused without it, nothing written). Details: docs/architecture/mcp-tool-reference.md#link_hierarchical"
    )]
    async fn link_hierarchical(
        &self,
        Parameters(params): Parameters<LinkHierarchicalParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::link_hierarchical::link_hierarchical(self, viewer, params, auth).await
    }

    #[tool(
        description = "Promote two existing claims into a mutually-exclusive alternative_of pair — the symmetric edge suggest_alternative_sets tells you to submit but link_epistemic/link_hierarchical cannot create — or, with source_type and target_type both \"workflow\", mark two rival workflows reaching the same goal (both must be readable and public, and you need authority over claim_a's workflow, as add_step does; find_workflow and find_workflow_hierarchical list the pair). Direction-agnostic and idempotent on the unordered {claim_a, claim_b} pair: re-runs return the existing edge_id with created=false. Optional target_claim_id (the shared target the two claims are rival supporters of) and rationale are validated and stored on the edge. Deliberately inert at write time — the belief effect of an alternative set flows later through CDST max-plausibility combine over the alternative_set view, not a Dempster re-wire here. All-or-nothing, on one transaction with the calling agent (your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write; this server's own agent on stdio)'s write authority: an edge touching a group-private claim you cannot read is reported as not found, and one touching a group-private claim owned by a group the calling agent cannot write (another agent's private claim) is refused with nothing written. Requires scope edges:write over HTTP, and claims:write as well for a pair of workflows (refused without it, nothing written). Details: docs/architecture/mcp-tool-reference.md#link_alternative"
    )]
    async fn link_alternative(
        &self,
        Parameters(params): Parameters<crate::types::LinkAlternativeParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::link_alternative::link_alternative(self, viewer, params, auth).await
    }

    #[tool(
        description = "Create a BELIEF-AFFECTING epistemic edge source -> target between two existing claims and wire it into Dempster-Shafer belief. Positive: supports, corroborates, elaborates, generalizes, specializes. Negative (mutual exclusion): contradicts, refutes. Moving no belief: cites, qualifies (a scope caveat: the source bounds the conditions under which the target applies; moves no belief), used instead of contradicts for a caveat, and SAME_MEANING_AS (an identity assertion: the two claims say the same thing and both stay current; moves no belief), in that exact spelling (equivalent_to, an evidential_support factor, goes to POST /api/v1/edges). For supersedes use supersede_claim. A positive edge carries the source's doubt too, so it can LOWER the target's belief: read target_belief. A negative edge cannot raise it. Idempotent on (source, target, relationship), and on the unordered pair for contradicts / corroborates: a re-hit returns the edge with was_created=false. The edge is written even when no belief moves: belief_wired=true means this call stored the edge's mass function and recomputed the target, else belief_wired_reason says why (source_has_no_belief, vacuous_source_mass, already_wired, structural_relationship, refused_or_failed, edge_retracted, source_author_unresolved). target_belief is belief_target_claim_id's cache as stored. A contradicts or refutes onto an undecomposed compound adds partial_contradiction_risk {conjuncts, hint}, or is refused (compound_contradiction_target) under EPIGRAPH_CONTRADICT_COMPOUND_GUARD=refuse. Edge, wiring and edge.added event commit together as the calling agent; an endpoint in a group-private claim you cannot write is refused, nothing written. On a PUBLIC claim you cannot write the mass function is your group's and the target's truth_value and labels are not written. Requires scope edges:write over HTTP. Details: docs/architecture/mcp-tool-reference.md#link_epistemic"
    )]
    async fn link_epistemic(
        &self,
        Parameters(params): Parameters<LinkEpistemicParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::link_epistemic::link_epistemic(self, viewer, params, auth).await
    }

    #[tool(
        description = "Create up to 1000 link_epistemic edges in one call, under link_epistemic's rules. Every row is validated before any write. mode: per_edge (default) or all_or_nothing; dry_run rolls back. One belief recompute per target. Requires scope edges:write over HTTP. Details: docs/architecture/mcp-tool-reference.md#batch_link_epistemic"
    )]
    async fn batch_link_epistemic(
        &self,
        Parameters(params): Parameters<crate::types::BatchLinkEpistemicParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::batch_link_epistemic::batch_link_epistemic(self, viewer, params, auth).await
    }

    #[tool(
        description = "Update an existing edge in place: retire it by closing its lifecycle window (valid_to) and/or shallow-merge a JSON object into its properties (the MCP form of PATCH /api/v1/edges/:id). At least one of valid_to / properties is required; properties must be a JSON object (a non-object would silently convert the JSONB column to an array via Postgres `||`). valid_to accepts an RFC3339 timestamp or the literal \"now\" (resolved server-side, since an MCP client has no wall clock). Retiring is the NON-DESTRUCTIVE correction: the row and its audit history survive. Emits edge.updated, plus edge.retired when valid_to is set. NOTE: this does not invalidate the Dempster-Shafer mass function that edge creation wired onto the target claim — the target's cached belief still reflects the retired edge. The update and its events commit together, with the calling agent (your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write; this server's own agent on stdio)'s write authority: an edge the CALLER cannot read, or one owned by a group the calling agent cannot write (one touching another agent's private claim), reports not found and nothing is written. An edge the caller can read but whose owner group the calling agent does not write is refused by name (not_owner). An executes edge from a workflow changes the plan's membership: on a public workflow it is refused to everyone (WEX01; use delete_step), and otherwise it needs a live admin of the workflow's owner group (WEX02), whichever group owns the edge. Requires scope edges:write over HTTP; setting valid_to on an edge with a workflow at either end requires claims:write as well. Details: docs/architecture/mcp-tool-reference.md#patch_edge"
    )]
    async fn patch_edge(
        &self,
        Parameters(params): Parameters<crate::types::PatchEdgeParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::edge_mutation::patch_edge(self, viewer, params, auth).await
    }

    #[tool(
        description = "Take an edge out of force by id: sets its valid_to to now (a RETRACTION; the row, its properties and signature survive and stay queryable). MCP-native wrapper for DELETE /api/v1/edges/:id. Use patch_edge with valid_to to retire an edge at a chosen time; delete_edge is for edges that should never have existed (e.g. a mislabeled contradicts edge). Errors if the edge id does not exist or is already retracted. Emits edge.deleted on the same transaction. An edge the CALLER cannot read, or one owned by a group the calling agent (your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write; this server's own agent on stdio) cannot write (one touching another agent's private claim), reports not found and nothing is written. NOTE: this does not invalidate the Dempster-Shafer mass function that edge creation wired onto the target claim — the target's cached belief still reflects the retracted edge. An executes edge from a workflow changes the plan's membership: on a public workflow it is refused to everyone (WEX01; use delete_step), and otherwise it needs a live admin of the workflow's owner group (WEX02), whichever group owns the edge."
    )]
    async fn delete_edge(
        &self,
        Parameters(params): Parameters<crate::types::DeleteEdgeParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::edge_mutation::delete_edge(self, viewer, params, auth).await
    }

    // ── Paper Queries (3 tools) ──

    #[tool(
        description = "Look up a paper by its DOI, returning its title, claim_count, the ingests of it, and ONE ingest's own authors and claims. Every ingester of a document writes its own record of it, so a listing is always one ingest (ingested_by): that ingest's authors next to that ingest's claims, never another's. ingests[] names every ingest {ingested_by, asserted_claim_count, first_written_at}, oldest first, at most ten (ingests_truncated); pass ingested_by to list another one (default: the first). authors[] lists only that ingest's authorships in force (an author the operator replaced is gone), in the document's author order: {agent_id, name, position, pending_countersign, ingested_by}. pending_countersign=true marks an author the ingester named without being or operating them: the ingester's word (ingested_by names it), not the person's authorship. claims[] is one page (limit, offset, has_more) of that ingest's claims, each with created_claim (true: THIS ingest created the claim, so its document's authors are its primary authors; false: the ingest found the claim already there). A claim the ingest asserted stays listed, with is_current=false, after a supersede or duplicate mark. Authors and claims are read only as the document ingest wrote them; asserted_claim_count counts the listed ingest's claims, and claim_count is the larger of the claims any ingest of the paper asserts and the claims labelled doi:<doi> (a presence signal for a partial ingest, not provenance)."
    )]
    async fn query_paper(
        &self,
        Parameters(params): Parameters<QueryPaperParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::paper_queries::query_paper(self, viewer, params).await
    }

    #[tool(
        description = "Find claims backed by a specific type of evidence (observation, computation, reference, testimony, document, figure, conversational, dataset). Searches every claim you can read, newest first."
    )]
    async fn query_claims_by_evidence(
        &self,
        Parameters(params): Parameters<QueryClaimsByEvidenceParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::paper_queries::query_claims_by_evidence(self, viewer, params).await
    }

    #[tool(
        description = "Find claims derived from a specific reasoning methodology (statistical, deductive, inductive, abductive, analogical, observational). Searches every claim you can read, newest first."
    )]
    async fn query_claims_by_methodology(
        &self,
        Parameters(params): Parameters<QueryClaimsByMethodologyParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::paper_queries::query_claims_by_methodology(self, viewer, params).await
    }

    #[tool(
        description = "Find claims by label using PostgreSQL array containment (GIN-indexed). Returns claims containing ALL specified labels. Useful for querying backlog items (e.g. [\"backlog\", \"pending\"]), workflows, or any labeled claim set. Current claims only by default: currency = current | superseded | all, as on query_claims (current_only is a deprecated alias; pass currency=\"all\" for superseded rows too). SHAPE-CHANGING OPT-IN: to page, pass `after` (\"\" for the first page): the response becomes {claims, next_cursor}; pass each `next_cursor` back as `after` until it is null. Without `after` the response is a bare array paged by `offset`, which drifts under concurrent writes."
    )]
    async fn query_claims_by_label(
        &self,
        Parameters(params): Parameters<QueryClaimsByLabelParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::paper_queries::query_claims_by_label(self, viewer, params).await
    }

    #[tool(
        description = "Recompute cached claim beliefs (Bel/Pl/BetP/conflict) from current mass_functions state. MOVED: a request-serving MCP server holds no maintenance connection, so the call is refused with nothing written (JSON-RPC -32600, data.status=moved, not retryable) and names the operator CLI that runs it on the maintenance DSN: recompute_claim_belief. Each claim's cache is written from ONE owner frame, chosen among the frames holding the claim's input BBAs (stored combination results are not inputs), a frame with an input the cache may fold (every source at least as widely readable as the claim) before one without, and then: binary_truth if the claim has an input there, else claim_validity, else the frame the cache already records (belief_frame_id) while it still holds an input, else the frame holding the claim's earliest input (ties by frame id). No other frame name plays a part, and no frame is created. The in-server sibling of the epigraph-recompute-belief CLI. Target by `claim_ids` (explicit), `labels` (e.g. a paper's claim set), or neither (bulk over all claims with BBAs, bounded by `limit`). Use after ingest or after editing calibration.toml / per-frame overrides so the cached scalars catch up to the combine path. Each claim's cache is recomputed in its own transaction; claims_recomputed and frame_writes count only claims whose cached belief columns (belief, plausibility, pignistic_prob, mass_on_empty, mass_on_missing, belief_frame_id) were actually written and committed, and a per-claim failure is rolled back and listed in errors. Requires scope claims:admin over HTTP (it reads and writes across every tenant). Details: docs/architecture/mcp-tool-reference.md#recompute_beliefs"
    )]
    async fn recompute_beliefs(
        &self,
        Parameters(params): Parameters<RecomputeBeliefsParams>,
    ) -> Result<CallToolResult, McpError> {
        let mut session = crate::maintenance::maintenance_tool_session(
            self,
            crate::maintenance::MaintenanceTool::RecomputeBeliefs,
        )
        .await?;
        tools::cdst_maintenance::recompute_beliefs(self, &mut session, params).await
    }

    // ── Workflows (8 tools) ──

    #[tool(
        description = "Store a new workflow with ordered steps and prerequisites. Returns a workflow_id from the hierarchical `workflows` table, NOT a claim id (`get_claim` on it 404s): retrieve it with `find_workflow` or `find_workflow_hierarchical`, and record runs with `report_workflow_outcome`. All-or-nothing: on any error nothing is written. The steps are filed under a phase titled 'Body', scoped to this workflow. VISIBILITY: by default PRIVATE to its owner group (your default team, as for submit_claim, else your home group); tenancy={\"visibility\":\"public\",\"owner_group_id\":G} publishes it, owned by a group G you write, and tenancy={\"visibility\":\"group\",\"owner_group_id\":G} keeps it private to G. A re-store of an existing goal writes nothing, and a re-store of a workflow you cannot read returns no workflow_id. The calling agent is recorded as submitter (never changed by a re-ingest), which is provenance and grants nothing: only a live writer of the owner group, or over HTTP the audited claims:admin path, may later add steps or a generation. A NEW generation of an existing canonical_name needs that authority over the lineage's latest generation and inherits its submitter, and parent_canonical_name is checked against the parent row it links. A refusal writes nothing; admitted writes are audited. AUTHORSHIP: every claim the call creates gets one AUTHORED edge from the acting agent; a claim it only reuses keeps its creator's edge. Details: docs/architecture/mcp-tool-reference.md#store_workflow"
    )]
    async fn store_workflow(
        &self,
        Parameters(params): Parameters<StoreWorkflowParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::workflows::store_workflow(self, viewer, params, auth).await
    }

    #[tool(
        description = "Search for existing workflows by goal using semantic search. Searches BOTH workflow stores — flat `workflow`-labelled claims and hierarchical `workflows` rows (what `store_workflow` / `ingest_workflow` write) — and returns one list ranked by similarity. Hierarchical workflows whose steps cannot be resolved are withheld rather than returned with an empty `steps` array. For a hierarchical result, `steps` is the frozen plan text recorded at ingest, not the current step versions: `has_evolved_steps` is true when a step has since been evolved (evolve_step), `evolved_steps` lists each such step with its current head (`head_claim_id`, `head_content`: the newest head with is_current=true, the one evolve_step acts on; `is_current` is false when every head of that step is retired; `pending_resolution` when concurrent heads exist), and `latest_generation` is the newest generation of the same canonical_name (a newer generation exists when it exceeds `generation`). Use find_workflow_hierarchical with resolve_to_latest=true for the full per-step head view. `plan_gaps` on a hierarchical result counts what `steps` may lack for you, as get_workflow_plan counts it: `hidden_count` (plan items you cannot read), `plan_index_gaps` (indices missing from the plan, at any level) and `retracted_edges` (removed items, whose indices are gaps too). All zero does not prove `steps` complete. A hierarchical result also lists `references`: the in-force workflow references you can read (invokes, depends_on, related_to, alternative_of), each with its `direction` (outgoing, incoming, or mutual for the symmetric two), the other workflow's id, canonical_name, generation and goal, and for a step claim's invokes `via_step_claim_id`. A flat result may carry `promotable` with `promotion_basis: \"self_reported\"`: advisory only, computed from outcome reports callers submitted themselves, with no independent review. Every result carries `portability`: the marker its owning team set with set_workflow_portability (\"portable\" or \"host:<name>\"), null when unmarked; unmarked workflows and flat claims are host-bound. The optional `portability` filter (\"portable\", \"host:<name>\" or \"host-bound\") returns only workflows that pass it, so an agent harness outside the host asks for \"portable\"."
    )]
    async fn find_workflow(
        &self,
        Parameters(params): Parameters<FindWorkflowParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::workflows::find_workflow(self, viewer, params).await
    }

    #[tool(
        description = "List a workflow's recent behavioral executions (step rows), newest first: success, quality, tool_pattern, deviation_count and step_beliefs (per-step deviation_reason), plus their success-rate. group_by_run_label adds a run_label_summary of outcome reports (one per run): success rate, metric mean/p50/p90, cost per success. Read-only, advisory telemetry for analysing or evolving a workflow. A workflow you cannot read returns no executions, like an unknown id."
    )]
    async fn get_workflow_executions(
        &self,
        Parameters(params): Parameters<GetWorkflowExecutionsParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::workflows::get_workflow_executions(self, viewer, params).await
    }

    #[tool(
        description = "Evaluate whether a workflow variant is statistically ready to be promoted over its immediate (variant_of) parent: the Wilson lower bound of the variant's behavioral success rate vs the parent's rate, over the same window, gated on a minimum sample. Read-only — returns a verdict, does not promote. The verdict is advisory and its promotion_basis is self_reported: the runs it counts are outcome reports callers submitted themselves, with no independent review."
    )]
    async fn evaluate_workflow_promotion(
        &self,
        Parameters(params): Parameters<EvaluateWorkflowPromotionParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::workflows::evaluate_workflow_promotion(self, viewer, params).await
    }

    #[tool(
        description = "Compare two run_label cohorts of a hierarchical workflow: is the candidate's success non-inferior (Wilson lower bound at least the baseline rate minus margin) and, with metric, its mean cost lower (seeded bootstrap 95% CI)? Returns both verdicts and a recommendation; under 10 runs a cohort is insufficient_data. Read-only and advisory; promotion_basis self_reported: outcome reports callers submitted (counted runs only)."
    )]
    async fn compare_workflow_cohorts(
        &self,
        Parameters(params): Parameters<CompareWorkflowCohortsParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::workflows::compare_workflow_cohorts(self, viewer, params).await
    }

    #[tool(
        description = "Re-evaluate a workflow variant's promotion verdict and write it to the variant's properties.promotion, overwriting any prior value (so a regressed variant is demoted, not left stale). The apply layer of the workflow-evolution gate; the maintenance pass calls this per candidate variant. Write: the caller must write the variant's owner group. The flag is advisory (promotion_basis self_reported: it rests on outcome reports callers submitted themselves); nothing acts on it automatically."
    )]
    async fn refresh_workflow_promotion(
        &self,
        Parameters(params): Parameters<EvaluateWorkflowPromotionParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::workflows::refresh_workflow_promotion(self, viewer, params).await
    }

    #[tool(
        description = "Record what actually happened when you used a workflow. success=true means the workflow's goal was achieved (every gate and check passed), not merely that every step ran; a run whose gates or checks failed is success=false. index_outcome=true also writes a belief-neutral, reporter-owned claim at your default visibility. For a workflows-table id (what `store_workflow` / `ingest_workflow` return) it delegates to `report_hierarchical_outcome` and has that tool's response and semantics (including where a report from a caller without authority over the workflow is stored and that it does not count toward promotion): counters plus per-step rows written all-or-nothing (an error writes nothing), no evidence, no belief change, NOT idempotent (do not retry a call that succeeded), and execution_log[].step_index mapped to the steps you can read in original plan order (an index that matches none is recorded with a null step_claim_id and listed in unresolved_step_indices). Legacy flat workflow claim IDs are still supported: there the run is recorded as evidence plus a Dempster-Shafer truth update, all-or-nothing (an error writes nothing, so an identical retry is safe). On a PUBLIC flat workflow claim owned by a group the calling agent (your OAuth agent over HTTP; this server's agent on stdio) cannot write (most shared workflows), the outcome evidence and its BBA are owned by the calling agent's own group (its operator's group for an operated agent) and stay public, the claim's cached belief is recombined through an audited path when it carries binary_truth or has no cache (cache_written; warning otherwise), and the claim's truth_value is NOT written (truth_written=false, truth_after=truth_before). A group-private workflow claim the calling agent cannot write is refused."
    )]
    async fn report_workflow_outcome(
        &self,
        Parameters(params): Parameters<ReportWorkflowOutcomeParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::workflows::report_workflow_outcome(self, viewer, params, auth).await
    }

    #[tool(
        description = "Deprecate a workflow (and, with cascade, its lineage), all-or-nothing. With cascade, a hierarchical lineage with a generation you cannot read is refused with nothing written, and so is a lineage, flat or hierarchical, with a descendant you can read but do not administer (a flat refusal names that descendant). A flat workflow claim gets truth 0.05 and is_current=false (cascade follows its variant_of / supersedes claims), and a `workflows` row sharing its id is retired with it. A hierarchical workflow id retires the workflow as a unit: its row gets `retired_at` (its truth_value is not changed; find_workflow_hierarchical hides it unless min_truth <= 0.05 and flags a retired head `lineage_head_deprecated`), and its thesis, phase and step claims are retired (truth 0.05, is_current=false, embeddings removed) unless another live workflow still executes them (kept_shared_claim_ids); operation atoms are never retired. With cascade, every later generation or variant naming it as parent goes too. A fork under another canonical_name that you cannot read belongs to its own group: the cascade neither deprecates it nor reports it, and it does not make the cascade refuse. AUTHORITY: deprecation is a retirement: only a live ADMIN of the owner group may deprecate it (a flat workflow: the claim's owner group), and no token scope replaces that; a writer, the recorded submitter, its operator and its delegates are refused with nothing written. A flat id must be a claim labelled `workflow`; any other claim is refused. On stdio this server's own agent must read the workflow and be a live admin of its owner group. Admitted writes are audited. The response lists only what changed: deprecated_ids and retired_claim_ids. An id that is neither a claim you can read nor a workflows row is an error. A retired claim is not revived when a later generation or add_step reuses its text. Details: docs/architecture/mcp-tool-reference.md#deprecate_workflow"
    )]
    async fn deprecate_workflow(
        &self,
        Parameters(params): Parameters<DeprecateWorkflowParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::workflows::deprecate_workflow(self, viewer, params, auth).await
    }

    // ── Hierarchical Workflows (4 tools) ──
    //
    // Counterparts to the flat `store_workflow` family above. These operate
    // on the `workflows` table where every step is a claim node connected
    // via `executes` edges, so each step accrues evidence and Darwinian
    // variants independently of its workflow root.

    #[tool(
        description = "Ingest a hierarchical WorkflowExtraction: persists thesis -> phases -> steps -> operation atoms as claims, with `executes` edges from the root to every planned claim (plan order). All-or-nothing: an error or refusal writes nothing. Re-ingesting an existing canonical_name+generation writes nothing. Returns workflow_id and step_claim_ids, the stored plan's step claims: entry i is step_index i in the outcome tools. Match entries by claim, not by the order you sent: a re-ingest lists the existing steps, and an older generation's order can reorder steps a new one shares with it. The list can be shorter than the plan: it ends at the first step whose position cannot be established, one you cannot read or one after a repeated step or operation text. get_workflow_plan's chain_order lists every step you can read. Thesis, phase and step claims are scoped to this canonical_name (atoms are shared by text); never reuse the thesis as a phase summary. The caller (OAuth agent over HTTP; this server's agent on stdio) is recorded as submitter and authors each claim it creates (one AUTHORED edge). The submitter is provenance and grants nothing: only a live owner-group writer, or over HTTP the audited claims:admin path, may later add steps or a generation. A new generation links to its parent: the parent_canonical_name row at generation - 1 when it exists, otherwise the highest existing generation of this canonical_name below it, unless parent_canonical_name names another lineage (then no parent). Naming a parent at generation 0 is refused. A generation above 0 with no steps is refused, and so is an extraction with no thesis and no phases. Generation 0 with a thesis and no steps is accepted (the store_workflow scaffold). TENANCY: a NEW workflow is PRIVATE to its owner group by default (your default team, else your home group); a new generation keeps its lineage's visibility. Pass tenancy={visibility: group|public, owner_group_id: G} to choose; the caller itself must be a live writer or admin of G. public alone publishes a new workflow, and is refused on a new generation of a group-private lineage. Reusing a claim private to a group you do not write is refused; reused claims are listed in reused_items when tenancy is given. embed=false (default true) embeds nothing. Authors resolve by name; source.authors[].agent_id or .orcid is refused. Details: docs/architecture/mcp-tool-reference.md#ingest_workflow"
    )]
    async fn ingest_workflow(
        &self,
        Parameters(params): Parameters<IngestWorkflowParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::workflow_ingest::ingest_workflow(self, viewer, params, auth).await
    }

    #[tool(
        description = "Create a generation-incremented hierarchical variant of an existing workflow: finds the latest generation of parent_canonical_name and ingests the extraction at generation + 1 in the same lineage (canonical_name and parent_canonical_name are both set to that param; cross-lineage variants are not supported). The extraction must carry at least one step: one with no steps (including steps under an unrecognised key) is refused as invalid params and mints nothing; fix the payload rather than retrying. Same all-or-nothing behaviour as ingest_workflow; texts unchanged from the parent are reused. The new generation keeps the lineage's visibility: a public lineage stays public (in its group when you write it, else your own), and a group-private lineage stays in its group, which the calling agent must write. AUTHORITY: a live writer (or admin) of the parent lineage's owner group, or over HTTP a claims:admin token whose client record still grants it (the audited admin path; claims:admin in the token alone is refused); the recorded submitter, its operator and its delegates hold no authority of their own. The new generation inherits the submitter. On stdio this server's own agent must read the workflow and be a live writer of its owner group; no admin path. Admitted writes are audited. AUTHORSHIP: every claim the call creates gets one AUTHORED edge from the acting agent (your OAuth agent over HTTP; this server's agent on stdio); a claim it only reuses keeps its creator's edge. Details: docs/architecture/mcp-tool-reference.md#improve_workflow_hierarchy"
    )]
    async fn improve_workflow_hierarchy(
        &self,
        Parameters(params): Parameters<ImproveWorkflowHierarchyParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::workflow_ingest::improve_workflow_hierarchy(self, viewer, params, auth).await
    }

    #[tool(
        description = "Search hierarchical workflows by free-text over goal and canonical_name (ILIKE). Returns `workflows`-table rows only (canonical_name, generation, parent_id); find_workflow also searches flat workflow claims. With resolve_to_latest=true the true lineage head (highest generation of each matched canonical_name) is always present and flagged `is_lineage_head`, even when its goal no longer matches the query or it is deprecated (`lineage_head_deprecated`). Each row then lists `resolved_steps`, the steps you can read, and `plan_gaps`: `hidden_count`, `plan_index_gaps` and `retracted_edges` as get_workflow_plan counts them, for what that list may lack (all zero does not prove it complete). A keyword search, not an enumeration: use list_workflows to walk every workflow you can read. Each row lists `references`: the in-force workflow references you can read (invokes, depends_on, related_to, alternative_of), with `direction` (outgoing, incoming, or mutual), the other workflow, and for a step claim's invokes `via_step_claim_id`. Each row carries `portability` (set_workflow_portability's marker, null when unmarked: host-bound); the optional `portability` filter returns only rows that pass it, and with resolve_to_latest a head that fails it is left out while the rows kept still say whether they are the head."
    )]
    async fn find_workflow_hierarchical(
        &self,
        Parameters(params): Parameters<FindWorkflowHierarchicalParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::workflow_hierarchical::find_workflow_hierarchical(self, viewer, params).await
    }

    #[tool(
        description = "Enumerate every workflow you can read, page by page, with no text filter: the exhaustive walk find_workflow and find_workflow_hierarchical (similarity / keyword search, which miss workflows whose goal and name lack the query words) are not. One entry per hierarchical LINEAGE (store \"hierarchical\": its head, the highest generation you can read, with canonical_name, generation, `generations` = how many generations of it you can read, goal, parent_id, created_at, truth_value, `retired_at`, `head_deprecated` = deprecate_workflow retired the head (its `retired_at` is set; truth_value is belief, not lifecycle), and `live_workflow_id` / `live_generation` = the highest generation you can read that is not retired, which is the generation find_workflow and find_workflow_hierarchical still return when a newer one was deprecated, null when none is), ordered by canonical_name; then one entry per flat `workflow`-labelled claim (store \"flat\": workflow_id, content, truth_value, labels, is_current), ordered by id. Pass the returned `next_cursor` back as `cursor` until it is null; each lineage is listed once even if it gains a generation while you page. A walk is not a snapshot: a lineage or flat workflow created while you page is missed if it sorts before your cursor (by canonical_name, or by its random claim id). By default deprecated workflows are left out (a lineage every readable generation of which is retired, a flat claim that is not current); a lineage whose head is deprecated but which still has a live generation IS listed by default, flagged `head_deprecated`. include_deprecated=true lists the deprecated ones too, flagged `deprecated`. Group-private workflows are listed only to readers of their group. Steps are not included: read a workflow's plan with get_workflow_plan. Each entry carries `portability`: a lineage's is its live generation's marker (the head's when none is live), null when unmarked (host-bound); a flat claim's is null. The optional `portability` filter (\"portable\", \"host:<name>\" or \"host-bound\") lists only entries that pass it; \"portable\" and \"host:<name>\" list no flat claims."
    )]
    async fn list_workflows(
        &self,
        Parameters(params): Parameters<ListWorkflowsParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::workflow_hierarchical::list_workflows(self, viewer, params).await
    }

    #[tool(
        description = "Mark one hierarchical workflow generation as portable or host-bound, the marker the `portability` filter of find_workflow, find_workflow_hierarchical, list_workflows and start_workflow_run reads. portability=\"portable\" says it runs in any agent harness (its steps name no host container path, chat tool or host-only tool); \"host:<name>\" says it needs that host; null clears the marker, and unmarked is host-bound. Stored in the row's metadata under `portability` with the wfd1 digest of the plan it marks (`portability_wfd1`), touching no other key. Bound to that plan: start_workflow_run counts it only while the plan still has that digest, so after add_step, delete_step or any other in-place plan change the generation is unmarked there until marked again; the finders read the stored marker alone. A plan with no wfd1 as you read it (an unreadable item, an unindexed or retracted edge, a plan_index gap or duplicate) cannot be marked. One generation only: a later generation starts unmarked until it is marked. Settable by the owning team: the caller must pass the workflow authority every workflow edit passes and must write the workflow's owner group; anyone else is refused with nothing written, and a workflow you cannot read is answered as not found. The write is recorded with its arm. Returns workflow_id, portability, wfd1 and previous_portability. Details: docs/architecture/mcp-tool-reference.md#set_workflow_portability"
    )]
    async fn set_workflow_portability(
        &self,
        Parameters(params): Parameters<crate::types::SetWorkflowPortabilityParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::workflow_hierarchical::set_workflow_portability(self, viewer, params, auth).await
    }

    #[tool(
        description = "Record an outcome for a hierarchical workflow run by workflows-table id. success=true means the workflow's goal was achieved (every gate and check passed), not merely that every step ran; a run whose gates or checks failed is success=false. Updates the rolling counters and writes one behavioral_executions row per step_execution, step_index mapped in PLAN order: the step_follows chain, so a step add_step inserted at slot i is step i (when the pairs fork or cycle, readers fall back to stored plan_index order). Writes no evidence and changes no belief. All-or-nothing: an error (including a step row the database refuses) writes nothing; a `quality` outside [0, 1] is refused before anything is written. NOT idempotent: do not retry a call that succeeded. A step_index that is out of range, whose step is not visible to you, or whose position in the plan cannot be established from the steps you can read is stored with a null step_claim_id and listed in unresolved_step_indices with a warning (the three causes are not told apart). A non-blank goal_text is embedded onto every step row (best-effort). A report from a live writer (or admin) of the workflow's owner group, or through the audited claims:admin path, keeps the workflow's visibility and counts toward promotion; any other reader's (its recorded submitter's included) is private to its own group (refused if it has none) and does not count. A caller that can read none of its steps (no step executes edge; a visible thesis, phase or shared operation atom does not count, so a plan with no steps is refused to every caller) gets the same not-found error as an unknown id, and nothing is written. Details: docs/architecture/mcp-tool-reference.md#report_hierarchical_outcome"
    )]
    async fn report_hierarchical_outcome(
        &self,
        Parameters(params): Parameters<ReportHierarchicalOutcomeParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::workflow_hierarchical::report_hierarchical_outcome(self, viewer, params, auth).await
    }

    #[tool(
        description = "Append or middle-insert a step into an existing hierarchical workflow. `position=None` appends; `position=Some(i)` inserts at the 0-indexed slot i of the `step_follows` chain, and the returned step_index is that chain slot. Plan order for find_workflow, find_workflow_hierarchical and the step_index of report_workflow_outcome / report_hierarchical_outcome is the step_follows chain, not plan_index; plan_index in the response is only the stored ordinal of the step's executes edge (null when left unindexed: an insert, unless the step is put back where the plan had it, and an append to a workflow with a non-public executes edge or no integer plan_index), while get_workflow_plan reports the stored plan_index order (its chain_order field lists the step_follows chain). Where the plan's step_follows pairs fork or cycle there is no single chain, and readers fall back to stored plan_index order. An add after which the plan would not read in the order asked for is refused with nothing written: the message names the step with two links, and appending still works. Idempotent on `(canonical_name, step_text)` via deterministic claim ID. All-or-nothing. The step takes the workflow's tenancy: a group-private workflow's group, or public for a public workflow. The step is scoped to this workflow. AUTHORITY: only a live writer (or admin) of the workflow's owner group, or over HTTP a claims:admin token whose client record still grants it (the audited admin path), may change it; the recorded submitter, its operator and its delegates hold no authority of their own, and anyone else is refused with nothing written, and a workflow you cannot read is answered exactly as an unknown canonical_name. On stdio this server's own agent must read the workflow and be a live writer of its owner group; no admin path. Admitted writes are audited. The calling agent (your OAuth agent over HTTP; this server's agent on stdio) authors every claim the call creates, with one AUTHORED edge each; a claim it only reuses keeps its creator's edge. Details: docs/architecture/mcp-tool-reference.md#add_step"
    )]
    async fn add_step(
        &self,
        Parameters(params): Parameters<crate::tools::step_ops::AddStepParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        // A viewer since batch H-b (H3): the caller's authority over the
        // workflow is checked against the workflow's owner group.
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::step_ops::add_step(self, viewer, params, auth).await
    }

    #[tool(
        description = "Remove a workflow step from the plan of the workflow's latest generation, by step_lineage_id. The latest generation's executes edge into the step is retired (valid_to set): find_workflow, find_workflow_hierarchical, get_workflow_plan, the outcome reports' step_index and add_step's position no longer count it, so the steps after it move up one slot. The step claim itself is not changed (its truth_value is belief, and older generations that share the claim keep it in their plans); history is preserved. A repeat call on a step the plan no longer runs is an error. The step_follows chain is kept whole: the steps before and after the removed one are linked with a new step_follows edge, so they keep their order (unless that order is another team's to state; that pair, and any other two steps the removal puts apart, is then listed in gap_left_open and read by plan_index). add_step with the same text puts the step back at the position it is given (its old step_follows edges are removed first; refused, with nothing written, when they cannot be removed or another generation's shared edges would place it elsewhere). The response lists the retired edge ids (retired_edge_ids). AUTHORITY: removing a step is a retirement: only a live ADMIN of the workflow's owner group may do it (the database re-checks exactly that on the write), and no token scope replaces that; a writer, the recorded submitter, its operator and its delegates are refused with nothing written, and a workflow you cannot read is answered exactly as an unknown canonical_name. On stdio this server's own agent must read the workflow and be a live admin of its owner group. Admitted writes are audited. Details: docs/architecture/mcp-tool-reference.md#delete_step"
    )]
    async fn delete_step(
        &self,
        Parameters(params): Parameters<crate::tools::step_ops::DeleteStepParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        // A viewer since batch H-b (H3); see `add_step`.
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::step_ops::delete_step(self, viewer, params, auth).await
    }

    // ── Graph (2 tools) ──

    #[tool(
        description = "Get the immediate graph neighborhood of any node (a claim, paper, workflow, agent, or any other entity type) — the connected edges you can see that are in force (include_retired adds the retired ones; every edge carries valid_to and retired), with optional relationship and direction filters. The node's type is read from its visible edges and returned as node_types; edges are read under each of those types, so a paper's asserts edges or a workflow's executes edges are returned, not only a claim's. truncated: true means more edges matched than limit (at most 200): narrow with relationship or direction. The id of a paper or an author record since merged into another record of the same document or author answers for that record when you can read both: node_id is then the surviving record and resolved_from the id you gave."
    )]
    async fn get_neighborhood(
        &self,
        Parameters(params): Parameters<GetNeighborhoodParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::graph::get_neighborhood(self, viewer, params).await
    }

    #[tool(
        description = "Walk the graph from a starting node of any entity type (multi-hop). BFS over outgoing edges with optional relationship filter and truth threshold. Each node reports node_type: 'claim' for a claim (with label, its authored truth_value, and belief_score: the effective Dempster-Shafer belief, the same value recall and recall_with_context report as belief_score, falling back to truth_value for a claim with no DS state), otherwise the type recorded on the edge that reached it ('paper', 'workflow', 'agent', ...), and 'unknown' only when no visible edge records one. The walk continues through non-claim nodes (e.g. paper -> asserts -> claim, workflow -> executes -> claim); min_truth filters claim nodes only, on belief_score. Edges are only those between returned nodes; edges_omitted counts the edges followed to nodes not returned (node limit reached or min_truth filtered), truncated: true means the walk is incomplete: the node limit stopped it, or a node had more than the 200 outgoing edges followed per node (newest first; edges_omitted is then a lower bound). Raise limit if it is below its maximum of 100, otherwise narrow the walk with relationship or max_depth. A start_id naming a paper or an author record since merged into another record of the same document or author starts at that record when you can read both: start_id is then the surviving record and resolved_from the id you gave. A failed read fails the call."
    )]
    async fn traverse(
        &self,
        Parameters(params): Parameters<TraverseParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::graph::traverse(self, viewer, params).await
    }

    // ── Challenges (4 tools) ──

    #[tool(
        description = "Submit a typed challenge against a claim. Types: insufficient_evidence, outdated_evidence, flawed_methodology, contradicting_evidence, factual_error. Returns {challenge_id, claim_id, challenge_type, state: 'pending'}. An open challenge changes no belief: get_claim and recall show it only as open_challenge_count, to callers who may read it, and list_challenges returns it. The challenge is filed as the calling principal (your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write; this server's agent on stdio). Refused with an error, writing nothing, when the claim is owned by a group the caller cannot write. Also refused, as duplicate_challenge, when you already have an open challenge on the claim with the same type and explanation; the error names that challenge."
    )]
    async fn challenge_claim(
        &self,
        Parameters(params): Parameters<ChallengeclaimParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        // A viewer since batch H-b, for its principal: the challenger.
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::challenges::challenge_claim(self, viewer, params, auth).await
    }

    #[tool(
        description = "List all challenges filed against a specific claim. With include_parents=true, also lists the open challenges filed on its decomposes_to parents, each tagged via_parent. A challenge that was settled, or was filed by a later resolution, carries resolutions: each resolution claim's id, author, verdict, and whether it is in_force and disputed."
    )]
    async fn list_challenges(
        &self,
        Parameters(params): Parameters<ListChallengesParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::challenges::list_challenges(self, viewer, params).await
    }

    #[tool(
        description = "Set the resolution status of a challenge filed against a claim you own: under_review, accepted or rejected (a pending challenge may be accepted or rejected directly). Accepting or rejecting writes a resolution claim authored by you; on a challenge already resolved, that claim challenges the earlier resolution, which stands, disputed, until the challenge on it is settled, and any other resolution still undecided. Only a writer of the challenged claim's owning group may do this; the challenger's own text and ownership are untouched. The resolver recorded is always the calling principal (your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write; this server's agent on stdio). A challenge you cannot see answers exactly as one that does not exist. Returns {challenge_id, claim_id, state, resolved_by, resolved_at, resolution_details, resolution_claim_id?, challenges_resolution_ids?, filed_challenge_ids?}."
    )]
    async fn resolve_challenge(
        &self,
        Parameters(params): Parameters<ResolveChallengeParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::challenges::resolve_challenge(self, viewer, params, auth).await
    }

    #[tool(
        description = "Withdraw a challenge you filed (state: withdrawn). Only its challenger may, only while it is pending or under_review; a settled verdict stands. Repeating it changes nothing. A challenge you cannot see answers as a nonexistent one. Returns {challenge_id, claim_id, state, resolved_by, resolved_at, resolution_details}."
    )]
    async fn withdraw_challenge(
        &self,
        Parameters(params): Parameters<WithdrawChallengeParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::challenges::withdraw_challenge(self, viewer, params, auth).await
    }

    // ── Events (2 tools) ──

    #[tool(
        description = "Query the event log by type, actor and group: the newest events by default, or with after a resumable feed that serves each event exactly once. An event naming a claim you cannot read is left out, and a tool.invoked event (one per MCP tool call) is returned only to the agent that made the call."
    )]
    async fn list_events(
        &self,
        Parameters(params): Parameters<ListEventsParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::events::list_events(self, viewer, params).await
    }

    #[tool(
        description = "Manually publish an event to the graph event log for audit and traceability. Over an authenticated (HTTP) connection the event's actor is the calling agent: actor_id may be omitted (it defaults to you) and any other agent's id is refused with nothing written. An event_type the server records itself (claim.created, agent.registered, edge.added and the like) is refused (EVT01) with nothing written."
    )]
    async fn publish_event(
        &self,
        Parameters(params): Parameters<PublishEventParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        // A viewer since the batch H-b review, for the write identity the
        // actor must match over HTTP.
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::events::publish_event(self, viewer, params, auth).await
    }

    // ── Batch / Stats (2 tools) ──

    #[tool(
        description = "Submit multiple claims in a single batch (max 100). Each entry takes the submit_claim fields: content, evidence_data and evidence_type are required; methodology (default inductive_generalization), confidence (default 0.5), source_url, reasoning, labels and novelty_threshold are optional. Entries are submitted one at a time, exactly as submit_claim, each on its own transaction; a refused entry writes nothing and the other entries still land. The response has submitted and errors (counts), error_details ({index, error, kind, code} per refused entry) and results, one per entry in input order: {index, status: 'ok', ...} carrying that entry's full submit_claim response (with its deduplicated block when it repeats an earlier entry or an existing claim; a repeat writes a CORROBORATED edge, not AUTHORED), or {index, status: 'error', error, kind, code}. kind is one of forbidden, not_found, conflict, invalid, unavailable, internal; code is the refusal code or null; code 'lock_conflict' with retryable: true means nothing of that entry was written and it can be sent again. When every entry is refused the result is also marked isError, with the same body; replaying a batch that landed does this, each entry carrying refusal: 'duplicate_evidence' and the existing claim_id. If the calling agent's personal-group membership was revoked (or, over HTTP, it has no live writable membership), every entry is refused; restoring it is an operator action. Details: docs/architecture/mcp-tool-reference.md#batch_submit_claims"
    )]
    async fn batch_submit_claims(
        &self,
        Parameters(params): Parameters<BatchSubmitClaimsParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::batch::batch_submit_claims(self, viewer, params, auth).await
    }

    #[tool(
        description = "Get aggregate system statistics — claim, evidence, edge, agent, and frame counts. Set detailed=true for breakdowns, including edges_signed / edges_unsigned (readable edges with and without a signature; edges_signed includes signatures made before the edge attestation scheme, so it bounds verifiable edges from above) and claims_signed / claims_unsigned (readable claims with and without a signature; claims_signed counts any stored signature, server attestation or agent signature, by presence and not verification). It also reports the cross-source sweep: cross_source_last_scan_at is when the sweep last marked a claim you can read as scanned (null if never; a sweep that marked none does not move it), and cross_source_never_scanned counts the readable claims it can take (current, embedded, not a document or workflow thesis, section/phase or paragraph/step) but has never marked as scanned."
    )]
    async fn system_stats(
        &self,
        Parameters(params): Parameters<SystemStatsParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::batch::system_stats(self, viewer, params).await
    }

    // ── Perspectives & Ownership (6 tools) ──

    #[tool(
        description = "Create a new perspective (viewpoint) for scoped belief reasoning. Perspectives can be associated with frames and agents. The perspective is owned by the calling agent (your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write; this server's own agent on stdio); over HTTP an owner_agent_id naming any other agent is refused with nothing written."
    )]
    async fn create_perspective(
        &self,
        Parameters(params): Parameters<CreatePerspectiveParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        // A viewer since batch H-b, for its principal: the default owner.
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::perspectives::create_perspective(self, viewer, params, auth).await
    }

    #[tool(
        description = "Set a perspective's source-reliability map (evidence-type tag -> alpha in [0,1]) — the frame-function lens read by scoped_belief / get_perspective_belief, so two observers weight the same evidence differently. An empty map clears the override. Keys are matched against each BBA's evidence_type lowercased and strict-key: a key that is not lowercase, or not in the evidence-type vocabulary, is still stored but is returned in unknown_keys (with one sentence per key in warnings). A key that is not lowercase never applies. A lowercase key outside the vocabulary matches no BBA any ingest or edge path writes, but it DOES weight BBAs submitted through submit_ds_evidence with that same unrecognised evidence_type, which that tool accepts (it reports them in its own unknown_keys). Both fields are omitted when every key is known. Unknown keys are a warning, never a refusal. Written with the calling agent's write authority (your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write; this server's own agent on stdio): a perspective you cannot read reports not found, one you cannot write is refused, and neither writes anything. Over HTTP it also requires the perspective's owner, the owner's operator, or claims:admin."
    )]
    async fn set_source_reliability(
        &self,
        Parameters(params): Parameters<SetSourceReliabilityParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        // A viewer since the batch H-b review: the perspective is read, owned
        // and written with the request's principal.
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::perspectives::set_source_reliability(self, viewer, params, auth).await
    }

    #[tool(description = "List all perspectives with optional limit.")]
    async fn list_perspectives(
        &self,
        Parameters(params): Parameters<ListPerspectivesParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::perspectives::list_perspectives(self, viewer, params).await
    }

    #[tool(description = "Get a single perspective by UUID.")]
    async fn get_perspective(
        &self,
        Parameters(params): Parameters<GetPerspectiveParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::perspectives::get_perspective(self, viewer, params).await
    }

    // `assign_ownership`, `get_ownership` and `update_partition` were three
    // tool-router entries here until PR-14. (Spelled without the attribute
    // token on purpose: `tool_viewer_coverage.rs` slices this file on that
    // literal, so writing it in a comment would inflate the tool count and
    // trip `tools_are_line_initial_attributes`.) They were the MCP half of the
    // legacy `ownership` ACL; the tenancy columns replaced the model, and
    // `get_ownership` in particular answered "who owns this and how private is
    // it" for any node to any caller, with no `Viewer` involved.

    // ── DS/Belief (7 tools — 4 enhanced + 3 new) ──

    #[tool(
        description = "Create a frame of discernment (set of mutually exclusive hypotheses) for Dempster-Shafer belief reasoning. Supports refinement hierarchies."
    )]
    async fn create_frame(
        &self,
        Parameters(params): Parameters<CreateFrameParams>,
    ) -> Result<CallToolResult, McpError> {
        tools::ds::create_frame(self, params).await
    }

    #[tool(
        description = "Submit Dempster-Shafer evidence (mass function / BBA) for a claim within a frame, optionally under a perspective_id. The belief is recomputed by the same combine recompute_beliefs uses (a Dempster fold over the claim's BBAs that reports the fold's aggregate conflict as mass_on_conflict), and the claim's cached belief changes only when this frame is its cache-owner frame; evidence on any other frame is stored and counted in bba_count, the response's belief is that frame's own combination, and warnings says so. On a compound claim EPIGRAPH_COMPOUND_WRITE_GUARD applies: warn (default) stores the BBA without folding it and lists the visible atoms in deprecated_compound_target; refuse answers invalid_params (data.error = compound_target, data.visible_atoms) with nothing written. File on the atoms instead. Frame assignment, BBA and belief commit together; every refusal (a claim you cannot read is not found; a group-private claim whose group the calling agent cannot write) writes nothing. Resubmitting for the same claim, frame and perspective_id REPLACES your earlier BBA: write_outcome is inserted, unchanged (deduplicated=true, not combined again) or replaced (replaced_bba is then the overwritten BBA as it was stored, when you may read it). list_claim_bbas shows which perspective_ids are taken. combination_method and gamma are DEPRECATED and do not change the belief (a non-Dempster method or any gamma adds a warning). An evidence_type with no calibrated weight is combined at 0.5 and returned in unknown_keys: a warning, never a refusal. On a PUBLIC claim you cannot write, the BBA is your group's and public, the claim's truth_value and labels are not written, and a missing binary_truth assignment can be created only at hypothesis_index 0. Requires scope evidence:write over HTTP. Details: docs/architecture/mcp-tool-reference.md#submit_ds_evidence"
    )]
    async fn submit_ds_evidence(
        &self,
        Parameters(params): Parameters<SubmitDsEvidenceParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::ds::submit_ds_evidence(self, viewer, params, auth).await
    }

    #[tool(
        description = "Retract ONE mass function (BBA) by its id, with a reason. A retracted BBA is excluded from every belief fold and read (DS combine, scoped and perspective belief, the atom cache, BetP) and is kept, with who retracted it, when and why, for audit; the claim's cached belief is then recomputed from the BBAs that remain, in the same transaction (belief_recomputed says whether a cache was written), or, when none remains, set to the explicit vacuous value Bel 0, Pl 1, BetP 0.5, not_enough_info (belief_vacated), and the stored scoped beliefs that folded the retracted BBA (the global scope, its own perspective's and those of communities counting that perspective) are deleted (scoped_beliefs_cleared; the next evidence write on that claim and frame stores fresh ones). Only a writer of the BBA's owning group may retract it, or a caller whose token carries claims:admin and whose token's own client record still holds that grant (recorded as arm=admin). A BBA you cannot read reports not found, exactly like a random id; one you can read but may not retract is refused; neither writes anything. The first retraction writes one security_events audit row (mass_functions.retract) holding the row as it was; retracting it again changes nothing and answers status=already_retracted. A retracted BBA keeps its key: a later write of the same claim, frame, source agent and perspective_id (for example resubmitting through submit_ds_evidence) is refused with an error coded RT07 and changes nothing; unretract_bba (audited) is the only way back. Written with the calling agent's write authority (your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write; this server's own agent on stdio). Requires scope evidence:write over HTTP."
    )]
    async fn retract_bba(
        &self,
        Parameters(params): Parameters<crate::tools::bba_retract::RetractBbaParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::bba_retract::retract_bba(self, viewer, params, auth).await
    }

    #[tool(
        description = "Un-retract ONE retracted mass function (BBA) by its id, with a reason: the only way a retracted BBA becomes live again (a write to its key, the same claim, frame, source agent and perspective_id, is refused with RT07 while it is retracted). It folds again with the masses it was retracted with; the claim's cached belief is recomputed from the live BBAs in the same transaction (belief_recomputed), and the stored scoped beliefs of its claim and frame that will fold it again (the global scope, its own perspective's and those of communities counting that perspective) are deleted (scoped_beliefs_cleared; the next evidence write stores fresh ones). The same authority as retract_bba: a writer of the BBA's owning group, or a caller whose token carries claims:admin and whose token's own client record still holds that grant (arm=admin); either may un-retract a retraction the other made. A BBA you cannot read reports not found, like a random id; one you can read but may not un-retract is refused; neither writes anything. An un-retraction writes one security_events audit row (mass_functions.unretract) with the reason and the row as it was; a BBA that is not retracted answers status=not_retracted and changes nothing. Written with the calling agent's write authority (your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write; this server's own agent on stdio). Requires scope evidence:write over HTTP."
    )]
    async fn unretract_bba(
        &self,
        Parameters(params): Parameters<crate::tools::bba_retract::UnretractBbaParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::bba_retract::unretract_bba(self, viewer, params, auth).await
    }

    #[tool(
        description = "Query the Dempster-Shafer belief interval for a claim. Returns Bel, Pl, ignorance, BetP, and CDST conflict/missing separation. A `shadow` object appears only when the server runs with EPIGRAPH_COMPOUND_BELIEF=shadow: the claim's atom-level view beside the served values, which it does not change. basis=derived: computed from N visible atoms (shadow.derived.leaves_used); not evidence about this claim; never cite or resubmit as evidence."
    )]
    async fn get_belief(
        &self,
        Parameters(params): Parameters<GetBeliefParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::ds::get_belief(self, viewer, params).await
    }

    #[tool(
        description = "List all frames of discernment with their hypotheses, version, and refinement info."
    )]
    async fn list_frames(
        &self,
        Parameters(params): Parameters<ListFramesParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::ds::list_frames(self, viewer, params).await
    }

    #[tool(
        description = "Compare 6 CDST combination rules on a claim's stored BBAs (conjunctive, Dempster, Yager open and closed, Dubois-Prade, Inagaki): per rule Bel/Pl/BetP and conflict/missing mass, plus the conflict K the inputs carry. Dempster's rule is the served fold every belief read uses; the other rules are a read-only research lens over the SAME inputs, nothing is written. The inputs are the BBAs you may read, discounted by reliability (and, with perspective_id, by that perspective's reliability maps, as scoped_belief computes it on this frame) and reduced by the same-source and same-human rules. fold_order lists the rows read, sorted (created_at, id); the non-associative rules fold the reduced inputs in that order (repeats of one source merge at the first one's place, and same-human sibling groups fold last), so a re-read gives the same numbers."
    )]
    async fn compare_methods(
        &self,
        Parameters(params): Parameters<CompareMethodsParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::ds::compare_methods(self, viewer, params).await
    }

    #[tool(
        description = "List the BBAs (mass functions) stored for ONE claim on ONE frame, one row per BBA: mass_function_id, source_agent_id, perspective_id, slot_kind, slot_id, masses (as stored, after any reliability discount), combination_method, source_strength, evidence_type, locality_tag, evidence_id, created_at. Read it before submit_ds_evidence: a BBA is keyed on (claim, frame, source agent, perspective_id), so a submission under a perspective_id that one of your agent's rows already holds REPLACES that row (or is refused with RT07 when a retracted BBA holds the key too). A null perspective_id is a key like any other; a row with a slot_kind (an edge, evidence, assessment or analysis BBA) never holds a submission's key, and slot_id is given only for an edge or evidence slot whose source was checked for you. If you do not know which source_agent_id is yours, treat every listed perspective_id as taken. The list holds the BBAs you may read, whose every source you can read too: cached combinations are not listed, nor are retracted BBAs, which keep their key (submitting there is refused with RT07). So a key that is not listed is not guaranteed free: check write_outcome after submitting. For a hypothesis promoted to research, evidence named on hypothesis_assessment is stored on research_validity: list that frame. Rows come oldest first, (created_at, id), the order of compare_methods' fold_order; page with after = next_cursor until it is null (limit 1 to 100, default 100). No BBA on the frame is an empty list. Read-only."
    )]
    async fn list_claim_bbas(
        &self,
        Parameters(params): Parameters<ListClaimBbasParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::ds::list_claim_bbas(self, viewer, params).await
    }

    #[tool(
        description = "Get belief scoped to a specific perspective or community, showing how different viewpoints assess a claim."
    )]
    async fn scoped_belief(
        &self,
        Parameters(params): Parameters<ScopedBeliefParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::ds::scoped_belief(self, viewer, params).await
    }

    #[tool(
        description = "Get the DS-vs-Bayesian KL divergence for a claim, measuring how much the Dempster-Shafer and Bayesian assessments disagree. Recorded by submit_ds_evidence, update_with_evidence and POST /frames/:id/evidence, and not on a claim's cold start: the update that first moves its Beta track off the Beta(1,1) prior records nothing, because one BBA against a mature BetP is not a disagreement. Such a claim has no divergence data until its next live evidence write. Rows older than 7 days are not served."
    )]
    async fn get_divergence(
        &self,
        Parameters(params): Parameters<GetDivergenceParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::ds::get_divergence(self, viewer, params).await
    }

    // ── Sheaf (3 tools) ──

    #[tool(
        description = "Check CDST sheaf consistency across all claims. Scans every claim's whole in-force epistemic neighbourhood (relationship names matched case-insensitively) and computes per-node consistency radii using restriction maps — identifies claims whose local belief diverges from what their epistemic neighbors would predict. Supporting neighbours (supports, elaborates, specializes, generalizes, corroborates) act as a one-sided floor: a claim is flagged only when its belief sits BELOW the strongest supporter's discounted belief, never for being over-supported. supports, elaborates, specializes and generalizes constrain only their target, not their source; corroborates constrains both ends. Refuting, contradicting and frame neighbours are scored symmetrically. `profile` selects the restriction factors. Returns sections sorted by inconsistency (worst first); `limit` caps the output, not the scan. When only rivals linked by alternative_of contradict a claim, its shortfall against its supporters is competition, not an inconsistency: it is left out of the radius and listed in `alternative_competition` with the rivals. Each entry gives `strongest_rival_disbelief` and `claim_disbelief` (1 - Pl): a rival far below the claim's own disbelief explains little of it. Use this to find belief staleness, local contradictions, and open-world spread in the knowledge graph."
    )]
    async fn check_sheaf_consistency(
        &self,
        Parameters(params): Parameters<CheckSheafConsistencyParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::sheaf::check_sheaf_consistency(self, viewer, params).await
    }

    #[tool(
        description = "Compute CDST sheaf cohomology — the global inconsistency measure for the knowledge graph. Returns decomposed H¹ with three channels: conflict_h1 (genuine belief contradictions), ignorance_h1 (epistemic staleness), and open_world_h1 (frame incompleteness spread). A supporting edge into a claim that only its alternative_of rivals contradict is competition, not an obstruction: it is left out of H¹ and listed in `alternative_competition` with the rivals. Each entry gives `strongest_rival_disbelief` and `claim_disbelief` (1 - Pl): a rival far below the target's own disbelief explains little of it. Use this to assess overall knowledge-graph health and triage which type of inconsistency dominates."
    )]
    async fn sheaf_cohomology(
        &self,
        Parameters(params): Parameters<SheafCohomologyParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::sheaf::sheaf_cohomology(self, viewer, params).await
    }

    #[tool(
        description = "Run Phase 2 sheaf reconciliation: clusters obstruction subgraphs and runs interval belief propagation within each cluster to propose updated belief intervals. Returns updated_intervals (suggested BetP/Bel/Pl corrections), frame_evidence_proposals (claims where new frame evidence would reduce open-world mass), and convergence status. Does NOT write to the database — results are proposals for human or automated review."
    )]
    async fn reconcile_sheaf(
        &self,
        Parameters(params): Parameters<ReconcileSheafParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::sheaf::reconcile_sheaf(self, viewer, params).await
    }

    // ── Embeddings (2 tools) ──

    #[tool(
        description = "Measure how densely claims cluster around a free-text query: claim count + similarity stats for its embedding ball. Mirrors POST /api/v1/embeddings/neighborhood-density. Returns n_claims, mean/median cosine similarity, a squashed sparsity score, and breakdowns by level + source_type. Defaults: radius=0.30 (cosine distance), max_sample=500 (clamped to [1, 5000]). Use this to detect dense regions that warrant theme sub-splitting and to drive the nightly theme-maintenance workflow."
    )]
    async fn embedding_neighborhood_density(
        &self,
        Parameters(params): Parameters<
            crate::tools::embeddings::EmbeddingNeighborhoodDensityParams,
        >,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::embeddings::embedding_neighborhood_density(self, viewer, params).await
    }

    #[tool(
        description = "Embed current, non-telemetry claims that have no claims.embedding, oldest first: generate and store the missing vector (is_current AND embedding IS NULL). MOVED: a request-serving MCP server holds no maintenance connection, so the call is refused with nothing written (JSON-RPC -32600, data.status=moved, not retryable) and names the operator CLI that runs it on the maintenance DSN: embed_backfill. Server-side counterpart to the embed_backfill CLI: the embed stage of the decompose→embed→cross-source-match pipeline. Selection is oldest-first so repeated runs drain the gap monotonically. Params: limit (default 200, clamped 1..=2000), dry_run (default false — count candidates without writing; safe with no OpenAI key), send_held (claim UUIDs to send although they are due to be sealed). Returns {candidates, embedded, failed, held, held_claims, dry_run}. Errors if the server has no OPENAI_API_KEY and dry_run is false. Covers every tenant's claims. A claim that is due to be sealed is not sent unless send_held names it: held counts those, held_claims lists up to 20 with the time the hold ends (null: no end date). A claim sealed or superseded between selection and store is not given a vector and is counted in failed. Requires scope claims:admin over HTTP (it reads and writes across every tenant). Details: docs/architecture/mcp-tool-reference.md#backfill_embeddings"
    )]
    async fn backfill_embeddings(
        &self,
        Parameters(params): Parameters<crate::tools::embeddings::BackfillEmbeddingsParams>,
    ) -> Result<CallToolResult, McpError> {
        let mut session = crate::maintenance::maintenance_tool_session(
            self,
            crate::maintenance::MaintenanceTool::BackfillEmbeddings,
        )
        .await?;
        crate::tools::embeddings::backfill_embeddings(self, &mut session, params).await
    }

    // ── Themes (2 read tools) ──

    #[tool(
        description = "List the themes of the theme layer, page by page (READ-ONLY): for each theme its id, label, description, live member_count (COUNT(*) of the is_current claims assigned to it that YOU can read), derived centroid_dim (1536 / 3072 / null), created_at and updated_at. Only themes with at least one current member you can read are listed. Optional label_prefix filter (e.g. \"auto\" for the legacy auto-NN family). Defaults: limit=50 (clamped 1..=500), offset=0. Response carries total / returned / has_more under the SAME predicate (prefix and visibility), so a limit/offset walk terminates exactly. Clusters nothing, wipes nothing, writes nothing — use this to answer \"what topics does this graph cover\"."
    )]
    async fn list_themes(
        &self,
        Parameters(params): Parameters<crate::tools::themes::ListThemesParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::themes::list_themes(self, viewer, params).await
    }

    #[tool(
        description = "Read the detail of ONE theme (READ-ONLY): its list_themes summary plus a page of member claim IDs (ids + truth_value + created_at — deliberately NOT content, so this is not a second unredacted content surface; resolve ids via get_claim, which redacts). Select with theme_id OR theme_label, never both; only themes with at least one current member you can read resolve. A malformed theme_id, an unknown or unreadable theme, a label matching nothing, and a label matching several themes are all REJECTED rather than silently widening the query (claim_themes has no UNIQUE(label) constraint). Members are ordered created_at ASC, id ASC — a total order, so a members_limit/members_offset walk yields each member exactly once. Defaults: members_limit=50 (max 500; 0 = summary only), members_offset=0. Response carries members_total / members_returned / members_has_more."
    )]
    async fn get_theme(
        &self,
        Parameters(params): Parameters<crate::tools::themes::GetThemeParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        crate::tools::themes::get_theme(self, viewer, params).await
    }

    // ── Cross-source matching (3 tools) ──

    #[tool(
        description = "Look up existing cross-source matches for a claim: match_candidates rows (any status), CORROBORATES edges already written, and sweep coverage (omitted for a claim you cannot read). `never_swept: true` means the matcher has not scanned this claim yet, so an empty list says nothing; `last_swept_at` is its last scan. A structural claim (thesis, section or paragraph, level 0-2) is never matched and is reported as `structural: true` with no `never_swept`. Read-only; no MCP tool runs the matcher on demand: the nightly `cross_source_sweep --apply` run seeds claims never scanned or last scanned over 7 days ago, newest first, up to its --limit. No fixed latency is promised."
    )]
    async fn find_cross_source_matches(
        &self,
        Parameters(params): Parameters<FindCrossSourceMatchesParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::matching::find_cross_source_matches(self, viewer, params).await
    }

    #[tool(
        description = "List match_candidates rows, sorted by score desc. Filter by status (pending|promoted|rejected|stale) or get all. `verifier_declined: true` means the verifier was last asked about the pair and gave no verdict; `verifier_failed: true` means the last call about the pair or one of its claims failed. Use this to triage what the matcher has surfaced."
    )]
    async fn list_match_candidates(
        &self,
        Parameters(params): Parameters<ListMatchCandidatesParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::matching::list_match_candidates(self, viewer, params).await
    }

    #[tool(
        description = "Decide a match candidate: 'promote' marks the row promoted and writes the edge its verifier_verdict calls for — corroborates for same/paraphrase/overlapping, contradicts for contradicts, and refused for distinct (no truthful edge exists; reject it instead). 'promote' is also refused, with data.code STRUCTURAL_ENDPOINT, when either claim is a structural node (a thesis, section or paragraph, properties.level 0-2), which is never a cross-source match, and with data.code VERIFIER_DECLINED when the verifier declined the pair when it was last asked (verifier_declined: true) or VERIFIER_FAILED when the last call about the pair or one of its claims failed (verifier_failed: true). 'reject' marks it rejected. To undo a promotion use retire_match_candidate (claims:admin). Honours read-only mode."
    )]
    async fn decide_match_candidate(
        &self,
        Parameters(params): Parameters<DecideMatchCandidateParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::matching::decide_match_candidate(self, viewer, params, auth).await
    }

    #[tool(
        description = "Retire a promoted match candidate: RETRACTS the matcher edge (closes valid_to — the row and its properties.decided_by survive, so the original promoter stays recoverable), deletes the factors/bp_messages/BBAs derived from it, flips the candidate to stale, and, when the retirement withdrew anything (an edge, factor or edge-keyed BBA), re-derives both endpoints' cached belief from the BBAs that survive (an endpoint no BBA backs has its cache cleared; reported as `belief_cascade`, which is empty for a candidate never promoted or already retired). Retirement is administrative end to end: the flip, the edge retraction and the derived-row deletes run together on the server's maintenance connection and are audited. Without one nothing changes and the retirement is recorded as a deferred request for the operator's replay (the result's `retired` and `cascade` say which: applied, deferred or failed, or obsolete when the candidate was decided again after the request: closed, never retried). Requires claims:admin, unlike promote/reject on decide_match_candidate: retirement withdraws an assertion another principal made, which is the same class of act as supersession. Honours read-only mode."
    )]
    // `pub` so `tests/matching_tools_smoke.rs` can drive this dispatch body,
    // not just the tool function under it: the maintenance-connection choice
    // below is wiring no other test reaches. It exposes nothing new: the tool
    // function it calls is already `pub`, and the `claims:admin` gate is
    // `call_tool`'s, not this method's.
    pub async fn retire_match_candidate(
        &self,
        Parameters(params): Parameters<RetireMatchCandidateParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::matching::retire_match_candidate(self, viewer, params, auth).await
    }

    // ── Candidate review (5 tools; backlog d24e7189) ──

    #[tool(
        description = "List the claims and edges waiting for review (candidates) that you can read, oldest first. A candidate is stored but moves no belief until it is committed. Each row gives its kind and id, a claim's content and author or an edge's relationship, source_id and target_id, the owning group, and can_decide: whether you write for that group and so may decide it with decide_candidate_claims or decide_candidate_edges. Filter with kind; page with limit and after (pass back next_cursor, which is absent on the last page). These are not the cross-source match rows of list_match_candidates."
    )]
    async fn list_candidates(
        &self,
        Parameters(params): Parameters<ListCandidatesParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::candidates::list_candidates(self, viewer, params).await
    }

    #[tool(
        description = "Commit or reject candidate claims, up to 500 in one call, all in one transaction. 'commit' makes each claim an ordinary one and gives the committed edges out of it the evidence they were waiting for, then refolds the claims those edges point at. 'reject' keeps the claim with your reason and it never moves belief. A committed claim whose text another live claim you can read already states is listed in live_twins with that claim's id; both stand. A decision is final. You can decide only claims owned by a group you write for; an id that is not a candidate claim you can decide is left as it is and listed in not_decided, without saying why. Refused, with nothing decided, when ids is empty or over 500, when decision is neither word, or when a rejection has no reason. Edges between the claims are decided separately, with decide_candidate_edges. Honours read-only mode."
    )]
    async fn decide_candidate_claims(
        &self,
        Parameters(params): Parameters<DecideCandidatesParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::candidates::decide_candidate_claims(self, viewer, params, auth).await
    }

    #[tool(
        description = "Commit or reject candidate edges, up to 500 in one call, all in one transaction. 'commit' puts each edge in force as link_epistemic would have: its evidence is stored from the source claim's belief and each target is refolded once. An edge out of a claim that is itself still a candidate is committed but moves nothing until that claim is committed too (decide_candidate_claims). 'reject' keeps the edge with your reason and it never moves belief. A committed edge that repeats a live link you can read is listed in live_twins with that link's id; both stand. A decision is final. You can decide only edges owned by a group you write for; an id that is not a candidate edge you can decide is left as it is and listed in not_decided, without saying why. Refused, with nothing decided, when ids is empty or over 500, when decision is neither word, or when a rejection has no reason. Requires scope edges:write. Honours read-only mode."
    )]
    async fn decide_candidate_edges(
        &self,
        Parameters(params): Parameters<DecideCandidatesParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::candidates::decide_candidate_edges(self, viewer, params, auth).await
    }

    #[tool(
        description = "Store a new claim for review instead of publishing it as settled: the claim is a candidate, and the edges out of it move no other claim's belief until a writer of its owning group commits it with decide_candidate_claims. Takes submit_claim's inputs (content, methodology, evidence_data, evidence_type and confidence are required) and stores the same evidence, trace and visibility. Readers of the owning group can already read it. Unlike submit_claim it never adds to an existing claim: content you already submitted, or a near-duplicate within novelty_threshold, is refused with the existing claim's id and nothing is written. Use submit_claim when no review is wanted. Honours read-only mode."
    )]
    async fn stage_candidate_claim(
        &self,
        Parameters(params): Parameters<SubmitClaimParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::candidates::stage_candidate_claim(self, viewer, params, auth).await
    }

    #[tool(
        description = "Store a link between two claims for review instead of putting it in force: the edge is a candidate and moves no belief until a writer of its owning group commits it with decide_candidate_edges. Takes link_epistemic's inputs and relationships (not shifted_to), and refuses what it refuses: a claim you cannot read, a self-loop, an unknown relationship. Also refused, with nothing written, when the link already exists or is already waiting for review; a rejected one may be staged again. Returns edge_id and owned_by_caller. Use link_epistemic when no review is wanted. Requires scope edges:write. Honours read-only mode."
    )]
    async fn stage_candidate_edge(
        &self,
        Parameters(params): Parameters<LinkEpistemicParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let viewer = &crate::tools::viewer::request_viewer(self, auth).await?;
        tools::candidates::stage_candidate_edge(self, viewer, params, auth).await
    }

    // ── Elevation (3 tools; elevation plan EL-11, EL-12b) ──

    #[tool(
        description = "Ask to ELEVATE this connection (sudo READ) for at most 15 minutes. Returns ONLY a URL: open it on the device that holds your passkey and confirm. Once confirmed, every request on this connection reads as an elevated custodian: read-only (every write is refused), and every read is recorded where the owners of the rows read can see it. Only a registered human who holds a live elevating role assignment, with a registered passkey, can elevate; agents never can. End it early with unsudo. Served only when the operator has enabled connector-mode elevation; otherwise use the CLI elevate path."
    )]
    // `pub` so a test can drive this dispatch body directly (the stdio
    // refusal is here, before any viewer is resolved).
    pub async fn sudo(
        &self,
        Parameters(params): Parameters<SudoParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth =
            tools::elevation::over_http(extensions.get::<epigraph_auth::AuthContext>(), "sudo")?;
        let viewer = &crate::tools::viewer::request_viewer(self, Some(auth)).await?;
        tools::elevation::sudo(self, viewer, auth, &params.reason).await
    }

    #[tool(
        description = "End this connection's elevation now (see sudo). Returns {\"ended\": true} when an elevation of yours was live and is now ended, else {\"ended\": false}."
    )]
    pub async fn unsudo(
        &self,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth =
            tools::elevation::over_http(extensions.get::<epigraph_auth::AuthContext>(), "unsudo")?;
        let viewer = &crate::tools::viewer::request_viewer(self, Some(auth)).await?;
        tools::elevation::unsudo(self, viewer, auth).await
    }

    #[tool(
        description = "Propose an administrative act (role.grant, role.end, claim.custodial_supersede, passkey.register) while ELEVATED. Returns ONLY a URL: open it on the device that holds your passkey and confirm the act it shows; the act is then executed once, by the maintenance command line (epigraph-operator ... --act <id>), within 30 minutes. Listed and served only to an elevated request; nothing is executed by this tool."
    )]
    pub async fn propose_admin_act(
        &self,
        Parameters(params): Parameters<ProposeAdminActParams>,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        let auth = tools::elevation::over_http(
            extensions.get::<epigraph_auth::AuthContext>(),
            tools::elevation::PROPOSE_ADMIN_ACT,
        )?;
        let viewer = &crate::tools::viewer::request_viewer(self, Some(auth)).await?;
        tools::elevation::propose_admin_act(
            self,
            viewer,
            auth,
            &params.kind,
            serde_json::Value::Object(params.args),
            &params.reason,
        )
        .await
    }

    // ── Meta (1 tool) ──

    #[tool(
        description = "List all MCP tools available on this server. Returns the name, description, and full JSON Schema for every registered tool — including tools your client may have DEFERRED (name visible but schema not loaded). Use this for runtime tool discovery and to load the schema of any tool your client could not call directly. The list reflects the live server state, including newly deployed tools not yet stored in the knowledge graph."
    )]
    async fn list_mcp_tools(
        &self,
        extensions: rmcp::model::Extensions,
    ) -> Result<CallToolResult, McpError> {
        // The SAME manifest `ServerHandler::list_tools` answers
        // (`manifest_for`, elevation plan EL-11): kernel tools as this caller
        // may see them, then every federated tool the gateway advertises.
        // `server_instructions` directs clients here to enumerate every tool
        // with its schema, so the federated tools must be present, and the
        // filter must be the same or this tool would bypass it. `call_tool`
        // has already stamped the switch and the elevation on the
        // `AuthContext`; stdio has none.
        let auth = extensions.get::<epigraph_auth::AuthContext>();
        let http = crate::caller_authority::CallerAuthority::of(auth).is_http();
        let tools = self.manifest_for(http, auth).await;
        Ok(CallToolResult::success(vec![ContentBlock::text(
            serde_json::to_string_pretty(&tools).map_err(crate::errors::internal_error)?,
        )]))
    }
}

impl EpiGraphMcpFull {
    /// Build the `instructions` string surfaced in the MCP `initialize`
    /// payload (`ServerInfo.instructions`).
    ///
    /// This is the ALWAYS-shown, never-deferred handshake text — clients
    /// (including the claude.ai web connector) render it verbatim before
    /// any `tools/list` page-in. We therefore use it to advertise the
    /// deferred-tool / tool-search gate: many clients list a tool's *name*
    /// but defer its *schema*, so a direct call fails with "not loaded
    /// yet / call tool-search first". That is client-side deferral, NOT a
    /// missing server tool — `tools/list` returns every registered tool.
    ///
    /// It states NO tool count (backlog d43cbba7). A count here could only be
    /// the unfiltered kernel router, while `tools/list` and `list_mcp_tools`
    /// answer per caller (elevation-gated tools are hidden from callers who
    /// cannot reach them) and append every federated tool, so no single
    /// number was true for every client. Clients enumerate instead.
    #[must_use]
    pub fn server_instructions(read_only: bool) -> String {
        let mode = if read_only { "read-only" } else { "full" };
        format!(
            "EpiGraph {mode} MCP server. \
             Many EpiGraph tools are DEFERRED by your client — their names may appear but \
             their schemas are not loaded, so a direct call can fail with \
             \"not loaded yet / call tool-search first\". This is NOT a missing tool. \
             Use your client's tool-search mechanism (e.g. tool_search / ToolSearch) to load \
             a tool's schema by name before calling it (the edge-writers submit_claim, \
             link_hierarchical, supersede_claim and the graph reads get_neighborhood, traverse, \
             query_claims are all available this way), or call list_mcp_tools (or tools/list) to \
             enumerate every tool you can call, federated tools included, with its full schema."
        )
    }
}

/// Who a tool call ran as, for its `tool.invoked` event
/// ([`EpiGraphMcpFull::emit_tool_invoked`]).
#[derive(Debug, Clone, Copy)]
pub enum ToolCaller<'a> {
    /// stdio: no `AuthContext`; the caller is this server's own agent.
    Stdio,
    /// HTTP: the request's `AuthContext`, `None` when no auth layer attached
    /// one (the listener arm with neither auth mode).
    Http(Option<&'a epigraph_auth::AuthContext>),
}

impl<'a> ToolCaller<'a> {
    /// The caller of a `call_tool` dispatch: `is_http` is whether the request
    /// came over HTTP (rmcp attached its `http::request::Parts`), `auth` the
    /// `AuthContext` it carries.
    #[must_use]
    pub fn of(is_http: bool, auth: Option<&'a epigraph_auth::AuthContext>) -> Self {
        if is_http {
            Self::Http(auth)
        } else {
            Self::Stdio
        }
    }
}

// Manual `ServerHandler` impl (in lieu of `#[tool_handler]`) so `call_tool`
// can be wrapped with durable event emission. Mirrors the macro's expansion
// for `list_tools` and `get_tool` verbatim — see
// `rmcp-macros/src/tool_handler.rs` (3.9.0) for the canonical body.
//
// `call_tool` is the single chokepoint for every MCP tool invocation. We
// emit one `tool.invoked` event per call (closes #61's tool.invoked
// requirement) and forward to the macro-built dispatcher unchanged. Event
// emission is best-effort but AWAITED (one INSERT per call, before
// dispatch); a failed event publish is logged and must not break tool
// dispatch. The event names the caller (`ToolCaller`), not this gateway.
impl ServerHandler for EpiGraphMcpFull {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions(Self::server_instructions(self.read_only))
    }

    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
        // For HTTP requests, the Bearer middleware (`auth::bearer_auth_middleware`)
        // inserts an `AuthContext` into request.extensions; rmcp's
        // `StreamableHttpService` forwards those into `context.extensions` via
        // `http::request::Parts` (see rmcp/src/transport/streamable_http_server/
        // tower.rs:326/384/463). For stdio transport there is no `Parts` attached —
        // the stdio process boundary is the trust gate and no auth check applies.
        let is_http_call;
        let mut auth_owned: Option<epigraph_auth::AuthContext>;
        // The verbatim caller bearer, present only on the HTTP path (stashed by
        // `auth::bearer_auth_middleware`). Needed to forward to a downstream
        // extension MCP on a federated call.
        let raw_token: Option<String>;
        {
            let http_parts = context.extensions.get::<Parts>();
            is_http_call = http_parts.is_some();
            // Clone the AuthContext out of the borrow so we can both
            // (a) run scope enforcement and (b) reassign `context`
            // below to insert it into rmcp's extensions map.
            auth_owned = http_parts
                .and_then(|p| p.extensions.get::<epigraph_auth::AuthContext>())
                .cloned();
            raw_token = http_parts
                .and_then(|p| p.extensions.get::<crate::auth::RawBearerToken>())
                .map(|t| t.0.clone());
        }
        // A DELEGATED run token (`dlg`) is checked FIRST, on every call, before
        // any other gate, the lineage write or the tool
        // (`tools::viewer::admit_delegated_call`: one read, none for any other
        // token). A tool that resolves no viewer is covered like one that
        // does; the live answer is handed to the tool's own viewer and
        // ownership checks below (`with_admitted_delegation`).
        let admitted_delegation =
            match tools::viewer::admit_delegated_call(self, auth_owned.as_ref(), &request.name)
                .await
            {
                Ok(admitted) => admitted,
                Err(err) => {
                    self.emit_tool_invoked(
                        &format!("denied:{}", request.name),
                        ToolCaller::of(is_http_call, auth_owned.as_ref()),
                    )
                    .await;
                    return Err(crate::errors::with_kind(err));
                }
            };
        // THE CHECK CHOKEPOINT's switch (elevation plan EL-10): whether the
        // caller's admin-only scopes count (`AuthContext::has_scope`). Read
        // before any scope gate, the federated one included, for a token it
        // can change an answer for; the bearer middleware's context leaves it
        // armed (fail closed) until read.
        if let Some(auth) = auth_owned
            .as_mut()
            .filter(|a| a.carries_switch_decided_scope())
        {
            auth.admin_scopes = self.admin_scope_posture().await;
        }

        // THE PER-ACCESS RECORDER (elevation plan EL-8; `crate::elevated_access`)
        // and THE CHECK CHOKEPOINT's elevation (EL-10). A request that MAY be
        // elevated has its viewer resolved once, here, before any scope gate:
        // elevated, the AuthContext carries the database-checked elevation (the
        // authority `has_scope` grants the admin-only read scopes from) and the
        // result is recorded before it is returned (or withheld); not
        // elevated, the claim and the family are stripped from the AuthContext
        // the tool sees, so the tool cannot resolve an elevated viewer this
        // wrapper did not see. Every other request pays nothing.
        //
        // `sudo` and `unsudo` act ON the caller's elevation, not AS it
        // (elevation plan EL-11): not resolved, not stripped, not recorded.
        // `sudo` needs the family a not-elevated request would lose, and an
        // `unsudo` would otherwise be recorded by the session it just ended.
        // Both stamp the principal's plain scoped viewer and read no row.
        let elevated = if tools::elevation::acts_on_the_elevation(&request.name) {
            None
        } else {
            self.elevation_at_dispatch(auth_owned.as_mut())
                .await
                .map_err(crate::errors::with_kind)?
        };
        if let (Some(viewer), Some(auth)) = (elevated.as_ref(), auth_owned.as_mut()) {
            auth.elevation = viewer.elevation().map(|e| epigraph_auth::ElevationRef {
                session_id: e.session_id,
                family_id: e.family_id,
            });
        }

        // FEDERATION BRANCH — only for names the static tool router does NOT own.
        // Must intercept BEFORE the static scope gate below: that gate fails
        // closed for any name absent from `SCOPE_MAP`, and federated tools are
        // deliberately not in `SCOPE_MAP`. Kept outside the `is_http_call` guard
        // so a stdio federated call reaches `enforce_federated_scope` and fails
        // closed there (no `AuthContext`) rather than falling through to a bare
        // "unknown tool" from the router. A genuinely-unknown name (neither
        // static nor federated) is reported as a ROUTING failure at the bottom
        // of this block — see `unknown_tool_error` — rather than borrowing the
        // static gate's authz-shaped "no scope mapping" (backlog ee50d10d).
        if self.tool_router.get(&request.name).is_none() {
            // `route_config` returns an OWNED config and releases the registry
            // lock before returning, so nothing below holds a guard across the
            // downstream `invoke` await.
            if let Some(ext) = self.federation.route_config(&request.name) {
                let ext_name = ext.name;
                let ext_scope = ext.scope;
                // (0) an ELEVATED request reaches no federated tool (review
                // cp1 COR-1's residual, elevation plan EL-10): it is proxied
                // under the caller's token, so neither the read-only refusal
                // below nor the per-access recorder would see it.
                if let Err(err) = Self::refuse_elevated_federated(elevated.is_some(), &request.name)
                {
                    self.emit_tool_invoked(
                        &format!("denied:{}:{}", ext_name, request.name),
                        ToolCaller::of(is_http_call, auth_owned.as_ref()),
                    )
                    .await;
                    return Err(err);
                }
                // (a) enforce the extension's configured scope against the caller.
                if let Err(err) =
                    Self::enforce_federated_scope(auth_owned.as_ref(), &request.name, &ext_scope)
                {
                    self.emit_tool_invoked(
                        &format!("denied:{}:{}", ext_name, request.name),
                        ToolCaller::of(is_http_call, auth_owned.as_ref()),
                    )
                    .await;
                    return Err(err);
                }
                // (b) require the caller's raw bearer: the gateway exchanges it at the
                // kernel's token endpoint (it never reaches the downstream).
                // A refusal like (0) and (a), so audited like them (backlog
                // b6559e75): reachable over HTTP by a caller the gates above
                // admit with no token, the unauthenticated listener's.
                let Some(token) = raw_token else {
                    self.emit_tool_invoked(
                        &format!("denied:{}:{}", ext_name, request.name),
                        ToolCaller::of(is_http_call, auth_owned.as_ref()),
                    )
                    .await;
                    return Err(crate::errors::denied(
                        "Unauthorized: no Bearer token to forward to the downstream extension \
                         (federated tools are unavailable over stdio)",
                    ));
                };
                // (c) durable audit event, namespaced by the owning extension.
                self.emit_tool_invoked(
                    &format!("{}:{}", ext_name, request.name),
                    ToolCaller::of(is_http_call, auth_owned.as_ref()),
                )
                .await;
                // (d) proxy to the downstream on a fresh session authenticated with a
                // token exchanged for the caller's (aud = the extension; c9b82fae).
                // A failure is answered as what it is (backlog 7ea4bd74): the
                // downstream's own JSON-RPC error unchanged, and a designed
                // message for an extension that is down or did not answer.
                // Every one of these used to reach the caller as the same
                // redacted "internal error".
                return self
                    .federation
                    .invoke(&request.name, &token, request.arguments)
                    .await
                    .map(rmcp::model::CallToolResponse::from)
                    .map_err(|e| crate::errors::federated_call_error(&ext_name, &request.name, e));
            }

            // Neither a kernel tool nor a federated route: a ROUTING failure.
            //
            // GATED ON THE CALLER ALREADY BEING AUTHENTICATED ON THE HTTP PATH,
            // and that is not decoration. `main.rs` has a router arm that
            // layers NEITHER auth middleware (given neither `--jwt-secret` nor
            // `--allow-unauthenticated-http` the `/mcp` service is nested
            // bare), so an unauthenticated HTTP call does reach here, and
            // `enforce_tool_scope`'s no-auth branch below is the only thing
            // refusing it — the property
            // `http_calls_cannot_reach_a_tool_without_an_auth_context.rs`
            // locks. Answering "unknown tool" ahead of that branch would turn
            // this into a PRE-AUTH tool-name oracle on exactly that arm. For a
            // caller who IS authenticated nothing new is disclosed: the old
            // "no scope mapping" answer already meant "absent from SCOPE_MAP",
            // and `scope_map_coverage` makes SCOPE_MAP total over kernel tools,
            // so the same name/no-name bit was already readable.
            //
            // stdio (`!is_http_call`) takes this arm too. It previously fell
            // through to the macro dispatcher's bare "unknown tool", so the
            // two transports now give the same, more useful answer.
            if !is_http_call || auth_owned.is_some() {
                return Err(Self::unknown_tool_error(
                    &request.name,
                    &self
                        .federation
                        .unhealthy_extension_candidates(&request.name),
                ));
            }
        }

        if is_http_call {
            if let Err(err) = Self::enforce_tool_scope(auth_owned.as_ref(), &request.name) {
                // Emit a denial audit event so 403s show up alongside successes.
                self.emit_tool_invoked(
                    &format!("denied:{}", request.name),
                    ToolCaller::of(is_http_call, auth_owned.as_ref()),
                )
                .await;
                return Err(crate::errors::with_kind(err));
            }
            // An elevated request is read-only: every write tool is refused
            // here, before dispatch (elevation plan §1.4).
            if let Err(err) = self
                .refuse_elevated_write(auth_owned.as_ref(), &request.name)
                .await
            {
                self.emit_tool_invoked(
                    &format!("denied:{}", request.name),
                    ToolCaller::of(is_http_call, auth_owned.as_ref()),
                )
                .await;
                return Err(crate::errors::with_kind(err));
            }
            // An HTTP listener must never serve as an operator-linked signer
            // (migration 107): it authors every caller's claims as this one
            // agent. The startup gate (`operator::refuse_operated_http_signer`)
            // runs once; this re-checks on EVERY call, so a link recorded after
            // startup refuses at once instead of taking effect until the next
            // restart. After the scope gate, so an unauthenticated caller learns
            // nothing about the signer. Federated calls returned above: they are
            // proxied under the caller's own token and never author as this
            // signer.
            if let Err(err) = crate::operator::refuse_linked_http_signer(self).await {
                self.emit_tool_invoked(
                    &format!("denied:{}", request.name),
                    ToolCaller::of(is_http_call, auth_owned.as_ref()),
                )
                .await;
                return Err(crate::errors::with_kind(err));
            }
        }

        // READ-ONLY MODE, derived from `SCOPE_MAP` (backlog 9ab1ffcb): on a
        // `--read-only` server every tool whose scope is not a `:read` scope
        // is refused here, on both transports, before rmcp parses its
        // arguments, its wrapper resolves a viewer, and before the
        // `tool.invoked` event, the lineage write and dispatch below. After
        // the HTTP scope gate, so an unauthenticated caller learns nothing
        // about which tools write. Federated calls returned above: proxied
        // under the caller's own token, as before. Not before EVERY database
        // touch: the gates above still read (and may resolve a viewer) first
        // -- `admit_delegated_call` for a delegated token,
        // `elevation_at_dispatch` for a token that may be elevated, and
        // `refuse_linked_http_signer` on HTTP. Moving those after this gate
        // belongs to the viewer-resolution half of 9ab1ffcb (and 8c4908d6).
        if let Err(err) = self.refuse_if_read_only(&request.name) {
            self.emit_tool_invoked(
                &format!("denied:{}", request.name),
                ToolCaller::of(is_http_call, auth_owned.as_ref()),
            )
            .await;
            return Err(crate::errors::with_kind(err));
        }

        let recording = elevated.as_ref().map(|_| {
            (
                request.name.to_string(),
                request.arguments.clone(),
                auth_owned.as_ref().map(|a| a.jti).unwrap_or_default(),
            )
        });

        // Single chokepoint for every MCP tool invocation: emit a durable
        // tool.invoked event before dispatch, then forward to the
        // macro-built dispatcher.
        //
        // **DO NOT remove this line without updating
        // `tests/event_log_wiring_tests.rs::tool_dispatch_emits_tool_invoked_event`.**
        self.emit_tool_invoked(
            &request.name,
            ToolCaller::of(is_http_call, auth_owned.as_ref()),
        )
        .await;

        // ── Auth-lineage provenance (OPERATED_BY) ───────────────────────────
        // When the caller authenticated under a user/agent scope, record that
        // THIS MCP agent acted on behalf of that principal
        // (`mcp_agent --OPERATED_BY--> auth.agent_id`, prov:actedOnBehalfOf).
        // `auth.agent_id == None`, or stdio (no `Parts` -> `auth_owned == None`),
        // writes NO edge. Best-effort + memoized inside the helper (per process
        // on the HTTP listener, for `auth_lineage_ttl`; see
        // `seen_auth_lineage`); borrow `auth_owned`
        // here (it is MOVED just below into `context`).
        //
        // A principal-less context (`auth::is_principal_less`, the
        // `--allow-unauthenticated-http` listener) writes NO edge either: no
        // token was presented, so nobody authenticated and "acted on behalf
        // of" would be false. Its injected principal is the listener's own
        // zero-membership reader agent, which writes nothing. An edge to the
        // reader would give the server agent a second OPERATED_BY target,
        // which the operator-link functions read as the fingerprint of a
        // shared HTTP signer and refuse to link.
        self.record_auth_lineage(
            auth_owned
                .as_ref()
                .filter(|a| !crate::auth::is_principal_less(a))
                .and_then(|a| a.agent_id),
        )
        .await;

        // Propagate the HTTP-side `AuthContext` (set by
        // `auth::bearer_auth_middleware` and forwarded by
        // `StreamableHttpService` through `http::request::Parts`) into
        // rmcp's `RequestContext::extensions` so per-tool handlers can
        // pull it out via the `rmcp::model::Extensions` extractor and
        // run per-row ownership checks (e.g. `resolve_backlog_item`'s
        // owner-or-`claims:admin` gate). For stdio transport there is
        // no `Parts` and no auth to copy; handlers see an empty
        // extensions map and fall back to coarse, signer-agent-based
        // checks.
        let mut context = context;
        if let Some(auth) = auth_owned {
            context.extensions.insert(auth);
        }

        // Arguments that do not deserialize leave rmcp as an `is_error` tool
        // result, before the tool runs. When the call's other parameters look
        // embedded inside one of its strings, that result also says so
        // (backlog 3883e9e7). Computed here because `request` moves below; it
        // scans nothing unless a required parameter is missing.
        let embedded_hint = self.tool_router.get(&request.name).and_then(|tool| {
            crate::errors::embedded_parameters_hint(&tool.input_schema, request.arguments.as_ref())
        });

        let tool_name = request.name.clone();
        let tcc = rmcp::handler::server::tool::ToolCallContext::new(self, request, context);
        let mut result = tools::viewer::with_admitted_delegation(
            admitted_delegation,
            self.tool_router.call(tcc),
        )
        .await;
        if let (Some(hint), Ok(rmcp::model::CallToolResponse::Complete(refused))) =
            (embedded_hint.as_deref(), result.as_mut())
        {
            crate::errors::hint_argument_refusal(refused, hint);
        }
        let answer = match (elevated, recording) {
            (Some(viewer), Some((tool, arguments, jti))) => {
                // An elevated call is recorded from its COMPLETE result. rmcp
                // 3.x lets a tool answer with an intermediate result instead
                // (`InputRequired` / `Task`); no kernel tool does, and one that
                // did would leave nothing whole to record, so it is withheld
                // (and the refusal recorded) rather than passed through
                // unrecorded.
                let complete = match result {
                    Ok(rmcp::model::CallToolResponse::Complete(r)) => Ok(r),
                    Ok(_) => Err(crate::errors::internal_error_text(
                        "an elevated tool call must complete in one round trip; \
                         the intermediate result is withheld",
                    )),
                    Err(e) => Err(e),
                };
                crate::elevated_access::record_elevated_call(
                    self,
                    &viewer,
                    &tool,
                    arguments.as_ref(),
                    jti,
                    complete,
                )
                .await
                .map(rmcp::model::CallToolResponse::from)
            }
            _ => result,
        };
        // Every kernel tool error leaves with its kind in `data` (backlog
        // 63e7fa8d): a helper in `errors` has set it already; this names it
        // for an error built elsewhere (rmcp's argument refusal, a tool's own
        // `data` body). A federated answer returned above and is not touched:
        // a downstream's refusal reaches the caller unchanged.
        // Before that, an attach that lost a lock conflict is told to send the
        // call again (`errors::ATTACH_TOOLS`).
        answer.map_err(|e| {
            crate::errors::with_kind(crate::errors::lock_conflict_answer(&tool_name, e))
        })
    }

    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListToolsResult, rmcp::ErrorData> {
        // Kernel tools first, then every federated tool the gateway currently
        // advertises. The two never share a name: the registry refuses an
        // extension tool named like a kernel tool (at boot, and leaves it
        // unrouted on a reconnect; backlog 351d3def).
        //
        // The kernel list is THIS caller's (elevation plan EL-11, D2):
        // `sudo`/`unsudo` only to a holder of a live elevating role, and an
        // admin-only-scoped tool only where the scope gate would admit it. The
        // HTTP transport carries `Parts` (and, behind the bearer, an
        // `AuthContext`); stdio carries neither.
        let parts = context.extensions.get::<Parts>();
        let http = parts.is_some();
        let auth = match parts.and_then(|p| p.extensions.get::<epigraph_auth::AuthContext>()) {
            Some(a) => Some(self.listing_auth(a.clone()).await),
            None => None,
        };
        let tools = self.manifest_for(http, auth.as_ref()).await;
        // The manifest is per caller (above), so it carries no cache hints of
        // its own: rmcp fills the absent ones with `ttlMs: 0` and
        // `cacheScope: "private"` for peers on protocol 2026-07-28 or later
        // (`ServerResult::fill_missing_cache_hints`), and omits them for
        // older peers. A `Public` scope would let a shared cache serve one
        // caller's manifest to another.
        Ok(rmcp::model::ListToolsResult::with_all_items(tools))
    }

    fn get_tool(&self, name: &str) -> Option<rmcp::model::Tool> {
        // Static router first, as in call_tool, then a federated tool from the
        // routing map. The registry never routes a kernel tool's name.
        self.tool_router.get(name).cloned().or_else(|| {
            self.federation
                .list_federated_tools()
                .into_iter()
                .find(|t| t.name.as_ref() == name)
        })
    }
}

#[cfg(test)]
mod scope_guard_tests {
    use super::*;
    use epigraph_auth::{AuthContext, ClientType};
    use uuid::Uuid;

    fn auth_with_scopes(scopes: &[&str]) -> AuthContext {
        AuthContext {
            client_id: Uuid::new_v4(),
            agent_id: None,
            owner_id: None,
            client_type: ClientType::Service,
            scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
            jti: Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
            delegated_by: None,
        }
    }

    #[test]
    fn scope_guard_allows_matching_scope() {
        let auth = auth_with_scopes(&["claims:admin"]);
        assert!(EpiGraphMcpFull::enforce_tool_scope(Some(&auth), "delete_edge").is_ok());
    }

    #[test]
    fn scope_guard_rejects_missing_scope() {
        let auth = auth_with_scopes(&["claims:write"]);
        let err = EpiGraphMcpFull::enforce_tool_scope(Some(&auth), "delete_edge")
            .expect_err("a claims:write token must NOT be allowed to delete_edge");
        // Error message should mention the required scope name so callers can
        // debug a 403 without reading the source.
        assert!(
            err.message.contains("claims:admin"),
            "error should cite the required scope; got: {}",
            err.message
        );
    }

    #[test]
    fn scope_guard_rejects_missing_auth_context() {
        let err = EpiGraphMcpFull::enforce_tool_scope(None, "query_claims")
            .expect_err("no AuthContext must yield 401-style rejection");
        assert!(
            err.message.to_lowercase().contains("auth"),
            "error should mention auth; got: {}",
            err.message
        );
    }

    #[test]
    fn scope_guard_rejects_unmapped_tool_by_default() {
        let auth = auth_with_scopes(&["claims:admin"]);
        let err = EpiGraphMcpFull::enforce_tool_scope(Some(&auth), "tool_that_does_not_exist")
            .expect_err("unmapped tool must fail closed");
        assert!(
            err.message.to_lowercase().contains("not authorized")
                || err.message.to_lowercase().contains("no scope mapping"),
            "error should indicate the tool isn't authorized; got: {}",
            err.message
        );
    }
}

#[cfg(test)]
mod instructions_tests {
    use super::*;

    /// The `initialize` instructions are the only EpiGraph text a client (incl.
    /// the claude.ai web connector) is GUARANTEED to render before any tool
    /// schema is paged in. This guards that the deferred-tool / tool-search
    /// gate guidance is present there, so an agent that sees a tool name but no
    /// schema knows how to load it (rather than reporting the tool "missing").
    ///
    /// No DB: `server_instructions` is a pure function of `read_only`, so it
    /// exercises the real production code path.
    #[test]
    fn instructions_advertise_the_tool_search_gate() {
        let s = EpiGraphMcpFull::server_instructions(false);

        // The gate must name a tool-search mechanism the client can act on.
        assert!(
            s.contains("tool_search") || s.contains("tool-search"),
            "instructions must point at the tool-search gate; got: {s}"
        );
        // ...and the always-available enumerate-every-schema escape hatch.
        assert!(
            s.contains("list_mcp_tools"),
            "instructions must mention list_mcp_tools as the schema-enumeration fallback; got: {s}"
        );
        // It must frame deferral as client-side, NOT a missing server tool —
        // that framing is the whole point (an agent reported tools "absent").
        assert!(
            s.contains("DEFERRED"),
            "instructions must explain tools are DEFERRED (not missing); got: {s}"
        );
    }

    /// The handshake carries NO tool count (backlog d43cbba7). The number it
    /// used to print was the unfiltered kernel router, while `tools/list` and
    /// `list_mcp_tools` answer per caller and include federated tools, so no
    /// single count was true for every client. Clients enumerate instead.
    #[test]
    fn instructions_carry_no_tool_count() {
        for read_only in [false, true] {
            let s = EpiGraphMcpFull::server_instructions(read_only);
            assert!(
                !s.contains("epistemic tools"),
                "the handshake must not state a tool count; got: {s}"
            );
            let words: Vec<&str> = s.split_whitespace().collect();
            for pair in words.windows(2) {
                assert!(
                    !(pair[0].chars().all(|c| c.is_ascii_digit()) && pair[1].starts_with("tool")),
                    "the handshake must not state a tool count ({} {}); got: {s}",
                    pair[0],
                    pair[1]
                );
            }
            // The enumeration route the count is replaced by stays.
            assert!(s.contains("list_mcp_tools"), "{s}");
        }
    }

    /// `read_only` only changes the human-readable mode label, not the
    /// registered tool set (read-only is enforced at call time, not
    /// registration).
    #[test]
    fn instructions_reflect_mode_label() {
        assert!(EpiGraphMcpFull::server_instructions(true).contains("read-only"));
        assert!(EpiGraphMcpFull::server_instructions(false).contains("full"));
    }
}

#[cfg(test)]
mod session_factory_tests {
    //! F1 (`da432f25`): every HTTP session of one listener shares ONE
    //! resolution of the server agent, so `agent_id()`'s provisioning call runs
    //! once per process, not once per session.
    //!
    //! `epigraph-mcp/tests/per_session_agent_resolution.rs` cannot pin this
    //! any more. Since migration 105 the provisioning function refuses a
    //! revoked row by itself, so that file's revoked-server arm also passes
    //! with a fresh cell per session. The batch F review measured this: 3
    //! passed with `SessionFactory::session` giving each session a new cell.
    //! What the shared cell still buys is the removal of the per-session
    //! write, and only this pin can see that.
    //!
    //! No database: the pool is lazy and points at a port nothing listens on,
    //! so any session that tried to resolve through the database would ERROR
    //! instead of answering.
    use super::*;

    fn unreachable_template() -> EpiGraphMcpFull {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(500))
            .connect_lazy("postgres://nobody:nothing@127.0.0.1:1/none")
            .expect("a lazy pool never connects at construction");
        let signer = Arc::new(AgentSigner::from_bytes(&[0x5Eu8; 32]).expect("signer"));
        let embedder = Arc::new(McpEmbedder::new(pool.clone(), None));
        EpiGraphMcpFull::new_shared_with_federation(
            pool,
            signer,
            embedder,
            false,
            crate::federation::SharedFederation::empty(),
            None,
        )
    }

    /// Structural: two sessions of one factory hold the SAME cell.
    #[tokio::test]
    async fn sessions_of_one_factory_share_the_agent_cell() {
        let sessions = SessionFactory::new(unreachable_template());
        let (a, b) = (sessions.session(), sessions.session());
        assert!(
            a.ctx.shares_agent_cell_with(&b.ctx),
            "every session must share the template's agent_db_id cell"
        );
        assert!(
            Arc::ptr_eq(&a.seen_auth_lineage, &b.seen_auth_lineage),
            "every session must share the template's OPERATED_BY memo: on rmcp 3.x's \
             stateless 2026-07-28 path the factory runs once per REQUEST"
        );
    }

    /// Behavioural: a principal one session has linked is NOT re-linked by a
    /// new session. rmcp 3.x runs the factory once per request on the
    /// stateless 2026-07-28 path, so a per-session memo would put
    /// `record_auth_lineage`'s database round trip (the signer lookup, a pool
    /// connection and the `OPERATED_BY` upsert) in front of every such tool
    /// call.
    ///
    /// The pool points at a listener that accepts and never answers, so any
    /// database access hangs until the 30 s acquire timeout; the memo hit
    /// must return well inside 5 s.
    ///
    /// Mutation: make `SessionFactory::session` give each session a fresh
    /// `seen_auth_lineage` -> the second call goes to the database and this
    /// test times out.
    #[tokio::test]
    async fn a_principal_linked_in_one_session_is_not_relinked_by_the_next() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a silent listener");
        let addr = silent.local_addr().expect("local addr");
        let accepted = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((conn, _)) = silent.accept().await {
                held.push(conn);
            }
        });
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_secs(30))
            .connect_lazy(&format!("postgres://nobody:nothing@{addr}/none"))
            .expect("a lazy pool never connects at construction");
        let signer = Arc::new(AgentSigner::from_bytes(&[0x5Eu8; 32]).expect("signer"));
        let embedder = Arc::new(McpEmbedder::new(pool.clone(), None));
        let sessions = SessionFactory::new(EpiGraphMcpFull::new_shared_with_federation(
            pool,
            signer,
            embedder,
            false,
            crate::federation::SharedFederation::empty(),
            None,
        ));

        let principal = uuid::Uuid::new_v4();
        // What a successful `record_auth_lineage` leaves behind in session one.
        sessions
            .session()
            .seen_auth_lineage
            .lock()
            .await
            .insert(principal, std::time::Instant::now());

        let next = sessions.session();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            next.record_auth_lineage(Some(principal)),
        )
        .await
        .expect("an already-linked principal must short-circuit, not reach the database");
        accepted.abort();
    }

    /// Behavioural, no database: a memo entry OLDER than the TTL is a miss, so
    /// the call goes back to the database (and would re-assert a retracted or
    /// deleted lineage edge) instead of short-circuiting for the life of the
    /// process. The pool points at a listener that accepts and never answers,
    /// so reaching the database hangs; the call must still be pending after
    /// 2 s. `tests/llm_agent_identity_test.rs` proves the rewrite on a real
    /// database.
    ///
    /// Mutation: make the memo hit ignore the entry's age -> the call returns
    /// at once and this test fails.
    #[tokio::test]
    async fn an_expired_lineage_memo_entry_goes_back_to_the_database() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a silent listener");
        let addr = silent.local_addr().expect("local addr");
        let accepted = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((conn, _)) = silent.accept().await {
                held.push(conn);
            }
        });
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_secs(30))
            .connect_lazy(&format!("postgres://nobody:nothing@{addr}/none"))
            .expect("a lazy pool never connects at construction");
        let signer = Arc::new(AgentSigner::from_bytes(&[0x5Eu8; 32]).expect("signer"));
        let embedder = Arc::new(McpEmbedder::new(pool.clone(), None));
        let ttl = std::time::Duration::from_millis(200);
        let server = EpiGraphMcpFull::new_shared_with_federation(
            pool,
            signer,
            embedder,
            false,
            crate::federation::SharedFederation::empty(),
            None,
        )
        .with_auth_lineage_ttl(ttl);

        let principal = uuid::Uuid::new_v4();
        server
            .seen_auth_lineage
            .lock()
            .await
            .insert(principal, std::time::Instant::now());
        // Fresh entry: a hit, returns without the database.
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            server.record_auth_lineage(Some(principal)),
        )
        .await
        .expect("a fresh memo entry must short-circuit");

        tokio::time::sleep(ttl + std::time::Duration::from_millis(100)).await;
        let expired = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            server.record_auth_lineage(Some(principal)),
        )
        .await;
        assert!(
            expired.is_err(),
            "an expired memo entry must go back to the database, not short-circuit"
        );
        accepted.abort();
    }

    /// Behavioural: once one session has resolved the agent, a NEW session
    /// answers `agent_id()` from the shared cell without touching the
    /// database. A fresh cell would try the unreachable pool and error.
    #[tokio::test]
    async fn a_new_session_answers_from_the_resolved_cell_without_the_database() {
        let sessions = SessionFactory::new(unreachable_template());
        let resolved = uuid::Uuid::new_v4();
        sessions
            .session()
            .ctx
            .seed_agent_id_for_tests(resolved)
            .await;

        let fresh = sessions.session();
        let got = fresh
            .agent_id()
            .await
            .expect("a new session must not re-resolve through the database");
        assert_eq!(got, resolved);
    }
}

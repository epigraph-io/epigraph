//! Agent repository for database operations

use crate::errors::DbError;
use chrono::{DateTime, Utc};
use epigraph_core::{Agent, AgentId};
use serde_json::Value as JsonValue;
use sqlx::PgPool;
use tracing::instrument;
use uuid::Uuid;

/// [`AgentRepository::author_binding`]'s label for an agent that IS a
/// registered human operator (migration 122, arm (a)).
pub const HUMAN_OPERATOR_BINDING: &str = "human_operator";

/// [`AgentRepository::author_binding`]'s label for an agent holding a LIVE
/// operator link to a registered human (migration 122, arm (b)).
pub const LIVE_LINK_BINDING: &str = "live_link";

/// [`AgentRepository::author_binding`]'s label for the agent of an OAuth
/// client on the author-binding allowlist (migration 149, arm (c)). Such an
/// agent is BOUND to a human but not OPERATED: it holds no link record, so it
/// keeps its HTTP token and viewer.
pub const CLIENT_ALLOWLIST_BINDING: &str = "client_allowlist";

/// The one statement of a delegated run token's liveness check, shared by
/// `AgentRepository::delegated_principal_pool` and
/// `AgentRepository::delegated_principal_conn` so the two cannot drift.
/// Binds: `$1` the delegator, `$2` the principal, `$3`
/// [`CLIENT_ALLOWLIST_BINDING`]. It stamps `$1` as `epigraph.principal_id`
/// transaction-locally first (migration 236).
const DELEGATED_PRINCIPAL_SQL: &str = "SELECT a.operator_id, a.operator_group_id \
       FROM (SELECT set_config('epigraph.principal_id', $1::text, true)::uuid \
                    AS delegator) s \
      CROSS JOIN LATERAL public.epigraph_operator_actor($2) a \
      WHERE public.epigraph_author_binding($1) = $3 \
        AND public.epigraph_human_of($1, true) = a.operator_id \
        AND EXISTS (SELECT 1 FROM public.epigraph_live_memberships(s.delegator) m \
                     WHERE m.group_id = a.operator_group_id \
                       AND m.role IN ('writer', 'admin'))";

/// The environment variable that switches delegated run tokens on for a
/// request-serving process ([`RunTokens`]). Read ONCE, at boot.
pub const RUN_TOKENS_ENV: &str = "EPIGRAPH_RUN_TOKENS";

/// Whether this process admits a delegated run token: an access token whose
/// `dlg` claim names a delegator that asked for it on an operated agent's
/// behalf. OFF by default in every constructor; ON only when the binary read
/// `EPIGRAPH_RUN_TOKENS=on` at boot ([`Self::from_env`]). While OFF, every
/// site that would admit such a token refuses it without a database read, so
/// the feature is dormant until an operator arms it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RunTokens {
    /// Delegated run tokens are refused everywhere.
    #[default]
    Off,
    /// A delegated run token is admitted where its delegation is live.
    On,
}

impl RunTokens {
    /// The switch's parse, apart from the environment: ONLY the exact value
    /// `on` (trimmed, case-insensitive) switches it on. Unset, empty, `true`,
    /// `1` or a typo leave it OFF.
    #[must_use]
    pub fn parse(raw: Option<&str>) -> Self {
        if raw.is_some_and(|v| v.trim().eq_ignore_ascii_case("on")) {
            Self::On
        } else {
            Self::Off
        }
    }

    /// Whether `raw` is SET to a value that is neither `on` nor `off`
    /// (trimmed, case-insensitive): a value [`Self::parse`] silently reads as
    /// OFF, which a binary warns about at boot so an operator who typed `true`
    /// or `1` learns why every delegated token is refused. Unset or blank is
    /// the plain default and is not flagged.
    #[must_use]
    pub fn is_unrecognised(raw: Option<&str>) -> bool {
        raw.map(str::trim).is_some_and(|v| {
            !v.is_empty() && !v.eq_ignore_ascii_case("on") && !v.eq_ignore_ascii_case("off")
        })
    }

    /// [`Self::parse`] of [`RUN_TOKENS_ENV`]. For a binary's boot only.
    #[must_use]
    pub fn from_env() -> Self {
        Self::parse(std::env::var(RUN_TOKENS_ENV).ok().as_deref())
    }
}

/// One ACTING operator link: the operator's agent id and the id of the
/// operator's personal group, which owns the operated agent's new claims.
///
/// Produced only by [`AgentRepository::operator_actor`] (migration 107's
/// `epigraph_operator_actor`): a not-retired link record, a live
/// `writer`/`admin` membership, and the operator's own personal group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorLink {
    pub operator_id: Uuid,
    pub operator_group_id: Uuid,
}

/// A LIVE delegation of an operated agent (a delegated run token's `dlg`):
/// the operator both sides answer to, and the operator's group the delegated
/// principal writes. Produced only by
/// [`AgentRepository::delegated_principal_pool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelegationLive {
    pub operator_id: Uuid,
    pub operator_group_id: Uuid,
}

/// The operator an AUTHOR's claims belong to, from the link record alone.
///
/// Produced only by [`AgentRepository::operator_of_author`] (migration 107's
/// `epigraph_operator_of_author`). Includes RETIRED links, and says nothing
/// about whether the agent may act: that is [`OperatorLink`]'s question.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow)]
pub struct AuthorOperator {
    pub operator_id: Uuid,
    pub operator_group_id: Uuid,
    /// The link is retired (migration 107 section 7): the agent never acts for
    /// the operator.
    pub retired: bool,
}

/// Whether an agent attached to a role may run now (migration 166's
/// `epigraph_role_agent_may_run`): the answer epigraph-mcp checks at boot and
/// the host checks before it starts a role's container or schedule.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct RoleAgentRunGate {
    /// `false` only for an agent with a live attachment whose role has no live
    /// holder, or whose linked human is not that holder.
    pub may_run: bool,
    /// The role of the first failing attachment, else of the first live one;
    /// `None` for an unattached agent.
    pub role: Option<String>,
    /// The holder, only when it is the agent's own linked human (`held`).
    pub holder: Option<Uuid>,
    /// `unattached`, `held`, `no_holder` or `not_holder`.
    pub reason: String,
}

/// What one [`AgentRepository::link_operator`] call did, for the startup log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow)]
pub struct OperatorLinkOutcome {
    /// The operator's personal group.
    pub operator_group_id: Uuid,
    /// This call created the operator's personal group (and seeded the
    /// operator's own `admin` row in it).
    pub group_created: bool,
    /// This call inserted the agent's `writer` membership.
    pub membership_created: bool,
    /// The agent's membership is live after the call. `false` means an operator
    /// revoked it and the call deliberately did not restore it.
    pub membership_live: bool,
    /// This call inserted the `OPERATED_BY` edge.
    pub edge_created: bool,
    /// The link is LIVE after the call, as the authoring and ownership paths
    /// read it (`epigraph_operator_actor` names this operator). This, not
    /// [`Self::membership_live`], is what decides whether the agent authors into
    /// the operator's group: a live membership whose role is no longer
    /// `writer`/`admin` is not a link.
    pub link_live: bool,
    /// The agent's link record is RETIRED (migration 107 section 7). A retired
    /// link is never promoted: the call inserted no membership, and the agent
    /// authors into its own group.
    pub link_retired: bool,
}

/// What one [`AgentRepository::link_retired_agent`] call did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow)]
pub struct RetiredLinkOutcome {
    /// The operator's personal group.
    pub operator_group_id: Uuid,
    /// This call created the operator's personal group.
    pub group_created: bool,
    /// This call inserted the `operator_links` row.
    pub link_created: bool,
    /// The agent's link record is retired after the call. Always `true` on
    /// success: an existing ACTOR link to this operator is refused, not left
    /// in place (migration 107 section 7).
    pub link_retired: bool,
    /// This call inserted the `OPERATED_BY` edge.
    pub edge_created: bool,
    /// The agent holds a live membership (of any role) in the operator's
    /// group. Never created or changed by this call. A live `writer`/`admin`
    /// row is refused before the call writes anything, so `true` here means a
    /// `reader` row; callers still surface it rather than report a clean
    /// retire.
    pub membership_live: bool,
}

/// A database row combining agent identity fields with capability flags.
///
/// Uses primitive types (no `epigraph-api` imports) so callers can convert
/// to their own domain types without a circular dependency.
#[derive(Debug, Clone)]
pub struct AgentIdentityRow {
    pub id: Uuid,
    pub public_key: Vec<u8>,
    pub display_name: Option<String>,
    pub created_at: DateTime<Utc>,
    pub labels: Vec<String>,
    pub orcid: Option<String>,
    pub ror_id: Option<String>,
    /// e.g. "researcher", "orchestrator", "tool_agent", "custom"
    pub role: String,
    /// e.g. "active", "suspended", "banned"
    pub state: String,
    /// Optional JSON blob describing the reason for the current state
    pub state_reason: Option<JsonValue>,
    pub parent_agent_id: Option<Uuid>,
    pub metadata: JsonValue,
    pub rate_limit_rpm: i32,
    pub concurrency_limit: i32,
    // Capability fields (NULL when no row in agent_capabilities yet)
    pub can_submit_claims: Option<bool>,
    pub can_provide_evidence: Option<bool>,
    pub can_challenge_claims: Option<bool>,
    pub can_invoke_tools: Option<bool>,
    pub can_spawn_agents: Option<bool>,
    pub can_modify_policies: Option<bool>,
    pub privileged_access: Option<bool>,
}

/// A writeable capabilities row.  Pass this to `update_capabilities`.
#[derive(Debug, Clone)]
pub struct AgentCapabilitiesRow {
    pub can_submit_claims: bool,
    pub can_provide_evidence: bool,
    pub can_challenge_claims: bool,
    pub can_invoke_tools: bool,
    pub can_spawn_agents: bool,
    pub can_modify_policies: bool,
    pub privileged_access: bool,
}

/// Filter for `find_by_capability`.  Each field is `Some(true)` to require
/// the capability, `Some(false)` to require its absence, or `None` to ignore.
#[derive(Debug, Clone, Default)]
pub struct CapabilityFilter {
    pub can_submit_claims: Option<bool>,
    pub can_provide_evidence: Option<bool>,
    pub can_challenge_claims: Option<bool>,
    pub can_invoke_tools: Option<bool>,
    pub can_spawn_agents: Option<bool>,
    pub can_modify_policies: Option<bool>,
    pub privileged_access: Option<bool>,
}

/// A Tier-B projection of one `agents` row, narrowed to what the reading
/// session may see (migration 309's `epigraph_agent_disclosure`).
///
/// See [`AgentRepository::get_public_profile`] for the rule. The four
/// always-present fields are the ones authorship rendering needs; the three
/// `Option` fields below are `None` when the viewer is not entitled to the
/// agent's PII, which is **indistinguishable from the agent simply not having
/// set them** — deliberately, so the projection is not itself an oracle for
/// "this agent has a private profile".
/// A human principal's own choice of who sees its name (migration 310): the
/// two values 062's CHECK admits on `agents.profile_visibility`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileVisibility {
    /// The name is shown to everyone.
    Public,
    /// The name is shown only to the readers 309's rule admits (teammates,
    /// readers of the person's claims, and everyone once the person or an
    /// agent bound to it made a public assertion while bound; 325, 332, 334).
    Group,
}

impl ProfileVisibility {
    /// The stored spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Group => "group",
        }
    }

    /// Parse the stored spelling; `None` for anything else.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "public" => Some(Self::Public),
            "group" => Some(Self::Group),
            _ => None,
        }
    }
}

/// What [`AgentRepository::set_profile_visibility_conn`] changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileVisibilitySet {
    /// The value before the call.
    pub previous: String,
    /// The value after the call.
    pub profile_visibility: String,
    /// Whether an anonymous outsider sees the principal's name after the
    /// call. True for `'public'`, and also for `'group'` while an agent ever
    /// bound to the principal has a public claim ("no anonymous claims").
    pub named_to_everyone: bool,
}

/// Map migration 310's refusals (`PVS01`..`PVS05`) to designed refusals of
/// the kind the refusal-code registry gives them (the VIS pattern,
/// `claim_visibility.rs::map_vis_error`).
fn map_profile_visibility_error(e: sqlx::Error) -> DbError {
    DbError::from_definer(e, crate::refusal_codes::Family::Pvs)
}

#[derive(Debug, Clone)]
pub struct AgentPublicProfile {
    pub id: Uuid,
    pub display_name: Option<String>,
    pub public_key: Vec<u8>,
    /// `ed25519`, `derived` (migration 061) or `seed-derived` (migration
    /// 230). Always returned: a caller that
    /// cannot tell a real verifier from the BLAKE3 placeholder will feed the
    /// placeholder to a signature check.
    pub key_kind: String,
    /// `public` or `group` (migration 062), shown only with the details; an
    /// unnamed human shows `public`, as a minted nameless service principal
    /// does (spec 2026-11-24-human-identity-visibility-design.md, B1, ruling
    /// C7).
    pub profile_visibility: Option<String>,
    /// `agents.properties` — `full_name`, `affiliations`, `email`. `None` when
    /// the viewer is not entitled to it.
    pub properties: Option<JsonValue>,
    pub orcid: Option<String>,
    pub ror_id: Option<String>,
}

/// `agents.key_kind` for an agent whose `public_key` is derived from a PUBLIC
/// seed (migration 230, backlog bfc2eff8): the `did_key_for_author` name and
/// ORCID keys of ingested authors, the `org:` keys of affiliations, the legacy
/// system-agent constant, and the unkeyed LLM identity
/// (`keypair_from_llm_agent_prehashed`). Each is `BLAKE3(seed)` used as the
/// Ed25519 SECRET, so anyone who knows the seed holds the private key. Such a
/// key names the agent and is NOT a signature verifier:
/// [`AgentRepository::public_key_if_signer`] returns `None` for it, as for
/// the OAuth placeholder `derived`, and so do the verifiers that read the
/// bare key directly (backlog 57943a39): `verify_claim`'s bare-key fallback
/// ([`AgentRepository::key_kind_of_public_key`]), the edge-signature check
/// and the OAuth agent assertion check. The claim and edge verifiers also
/// skip such an agent's `identity-legacy` row, which carries the same key
/// (`AgentKeyRepository::attested_keys_for_claim`), so re-marking an existing
/// row is enough. Insert these rows with
/// [`AgentRepository::create_seed_derived_conn`] (over HTTP, `POST /agents`
/// with `key_kind: "seed-derived"`).
pub const KEY_KIND_SEED_DERIVED: &str = "seed-derived";

/// The `agents.properties` field that records, for a public identifier stored
/// while another row held its key, which key it stands for (lower-case hex).
///
/// Only [`AgentRepository::create_public_identifier_conn`] writes it, with the
/// row. No route, tool or import stores a caller's `properties` on an agent,
/// and `tests/agent_name_disclosure_lint.rs` reviews every statement that
/// writes the column, so the field is the server's own word.
pub const STANDS_FOR_KEY: &str = "stands_for_key";

/// The `properties` of the node that stands for `key`.
fn stands_for(key: &[u8; 32]) -> serde_json::Value {
    let mut properties = serde_json::Map::new();
    properties.insert(STANDS_FOR_KEY.to_string(), hex::encode(key).into());
    properties.into()
}

/// `agents.display_name` is `varchar(255)`.
const DISPLAY_NAME_MAX_CHARS: usize = 255;

/// Unicode general category `Cf` (format characters: bidi controls and
/// isolates, zero-width spaces and joiners, the BOM, tag characters, ...),
/// as of Unicode 15.1. A name carrying one can render as another name.
fn is_format_char(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// The person's name an identity provider asserted for an OAuth client, or
/// `None` when the client is not provider-provisioned or carries no usable
/// name (human-identity visibility spec, section 9.2).
///
/// `Some` only when ALL hold:
/// * `client_type == "human"`;
/// * `client_id` contains `':'`. Only
///   `oauth/providers/provision.rs::provision_external_user_client` mints that
///   shape (`<provider>:<subject>`); a DCR or legacy human registration
///   (`epigraph_<hex>`) chose its own `client_name`, so it is never trusted as
///   a person's name (`identity_provisioning.rs::
///   only_provider_provisioning_mints_a_colon_client_id` pins the creators);
/// * the name, trimmed and with whitespace runs collapsed to one space, is
///   non-empty, at most 255 characters, has no control (`Cc`) or format
///   (`Cf`) character, contains no `'@'`, and is not
///   `legal_contact_email` in any letter case. `provision.rs` stores
///   `identity.name.unwrap_or(email)` as `client_name`, so a provider that
///   sent no name leaves the EMAIL there, and an email must never become a
///   display name.
#[must_use]
pub fn provider_asserted_person_name(
    client_type: &str,
    client_id: &str,
    client_name: &str,
    legal_contact_email: Option<&str>,
) -> Option<String> {
    if client_type != "human" || !client_id.contains(':') {
        return None;
    }
    // Whitespace runs (tabs and newlines included) collapse to one space; any
    // control or format character left after that refuses the name.
    let name = client_name.split_whitespace().collect::<Vec<_>>().join(" ");
    if name.chars().any(|c| c.is_control() || is_format_char(c)) {
        return None;
    }
    if name.is_empty() || name.chars().count() > DISPLAY_NAME_MAX_CHARS || name.contains('@') {
        return None;
    }
    // Defence in depth, kept on purpose: while the '@' arm above stands, every
    // email address is refused there first, so no test can tell this arm
    // apart (review finding tests#6, an equivalent mutant). It still refuses
    // the contact address if that arm is ever relaxed (for a name that
    // legitimately contains '@'), so the brief's "never copy an email into
    // display_name" does not rest on one check.
    if legal_contact_email.is_some_and(|e| e.trim().eq_ignore_ascii_case(&name)) {
        return None;
    }
    Some(name)
}

/// Step 2 of [`AgentRepository::ensure_for_client`]: refuse to adopt an
/// `ed25519` row whose key anyone can compute (backlog 55fba366).
///
/// `llm` is the row's LLM-identity marker (`properties ? 'llm_model'` or
/// `source = 'mcp-llm-agent'`). The marker is self-writable by the row, which
/// is fine here: it can only make a row REFUSE adoption, never admit one.
/// The author test recomputes `did_key_for_author` from the row's own name and
/// ORCID, the rule `find_agent` reports as `name_derived_key` /
/// `orcid_derived_key`.
fn refuse_computable_key_adoption(
    client_row_id: Uuid,
    public_key: &[u8],
    display_name: Option<&str>,
    orcid: Option<&str>,
    llm: bool,
) -> Result<(), DbError> {
    let (by_name, by_orcid) =
        crate::repos::agent_lookup::derived_key_evidence(public_key, display_name, orcid);
    let what = if llm {
        "an LLM agent identity"
    } else if by_name || by_orcid {
        "an author node whose key is derived from its name or ORCID"
    } else {
        return Ok(());
    };
    Err(DbError::Refused {
        kind: crate::errors::RefusalKind::Authority,
        message: format!(
            "oauth client {client_row_id}: the agent holding this client's key is {what}; its \
             private key is computable from public inputs, so holding it does not prove being \
             that agent, and it is not adopted as an OAuth principal. Nothing was linked."
        ),
    })
}

/// The `agents.agent_type` a self-provisioned SIGNER declares when it is
/// created through [`AgentRepository::create_signer_conn`] (backlog 9d4673a0).
///
/// [`AgentRepository::create`] never names `agent_type`, so its rows take
/// migration 001's column default `'human'`. A process's own signing identity
/// is never a human: migrations 161/166/195 accept a lineage parent only when
/// `agent_type IS DISTINCT FROM 'human'`, and 166's ROL02 refuses to attach a
/// `'human'` row to a role. The type is closed to the two values the kernel
/// uses for a non-human principal (`'llm'` is what 161's registration
/// inserts; `'software_agent'` is what `ensure_for_client` maps an agent or
/// service OAuth client to), so this path can never mint a `'human'`,
/// `'role'` or `'system'` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerAgentType {
    /// An LLM-driven identity (its key is derived from a model and prompt).
    Llm,
    /// Any other software signer.
    SoftwareAgent,
}

impl SignerAgentType {
    /// The stored `agents.agent_type` value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Llm => "llm",
            Self::SoftwareAgent => "software_agent",
        }
    }
}

/// Repository for Agent operations
pub struct AgentRepository;

/// How a writer speaks for an agent ([`AgentRepository::speaks_for`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpeaksFor {
    /// The agent is the writer's own write identity.
    Itself,
    /// The writer is the human the agent acts for, through a live binding.
    Operator,
}

/// May a request's authenticated principal NAME another agent as the author
/// of the claim it writes ([`AgentRepository::author_naming`])? The verdict
/// migration 122's claims trigger reaches on an application session (the
/// writer check, then `epigraph_require_attributable`), decided BEFORE the
/// request reads anything for that author.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorNaming {
    /// The writer is the author, or both belong to one live human, or the
    /// database does not bind authors at all (not armed, or this process's
    /// valve relieves the binding the case turns on).
    Admitted,
    /// `OPL01`: the writer is bound to no human, or the author is bound to no
    /// live human (unbound, or a retired identity of the writer's own human).
    Unbound,
    /// `OPL02`: the author belongs to another human than the writer's.
    OtherHuman,
}

/// The five facts [`AuthorNaming`] is decided from, read in one statement by
/// [`AgentRepository::author_naming`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorNamingFacts {
    /// `epigraph_operator_binding_armed()`.
    pub armed: bool,
    /// `epigraph_operator_binding_enforced()` on the asking connection: armed
    /// and the process's valve not off.
    pub enforced: bool,
    /// `epigraph_human_of(writer, true)`.
    pub writer_human: Option<Uuid>,
    /// `epigraph_human_of(author, true)`.
    pub author_live_human: Option<Uuid>,
    /// `epigraph_human_of(author, false)`: a retired identity's human too.
    pub author_any_human: Option<Uuid>,
}

impl AuthorNamingFacts {
    /// The verdict, in the trigger's order: the writer binding (`OPL01`, the
    /// valve relieves it), then attribution (`OPL02` across humans on arming
    /// alone, whatever the valve; `OPL01` for an author bound to no live
    /// human, which the valve relieves). The writer-is-the-author case is the
    /// caller's ([`AgentRepository::author_naming`] never reads for it).
    #[must_use]
    pub fn verdict(&self) -> AuthorNaming {
        if self.writer_human.is_some() && self.author_live_human == self.writer_human {
            return AuthorNaming::Admitted;
        }
        if !self.armed {
            return AuthorNaming::Admitted;
        }
        if self.writer_human.is_none() && self.enforced {
            return AuthorNaming::Unbound;
        }
        if self.author_any_human.is_some() && self.author_any_human != self.writer_human {
            return AuthorNaming::OtherHuman;
        }
        if self.enforced {
            AuthorNaming::Unbound
        } else {
            AuthorNaming::Admitted
        }
    }
}

impl AgentRepository {
    /// May `writer` (a request's authenticated principal) name `author` as
    /// the author of the claim it is about to write? [`AuthorNaming`], from
    /// the binding facts alone (`epigraph_human_of`, the arming and the
    /// valve), never from anything about `author`'s groups.
    ///
    /// A write path that resolves the AUTHOR's visibility (its team lists,
    /// its defaults) before its stamped transaction asks this first, so a
    /// caller cannot read another human's agent's teams through the
    /// resolution's answers and refusals (backlog 1c5edc26). The claims
    /// trigger still decides the write; this only refuses earlier what it
    /// would refuse, and with the same codes.
    ///
    /// `writer == Some(author)` is [`AuthorNaming::Admitted`] without a read.
    /// Asked on any connection: every function read is an app-callable
    /// definer, and the valve is read from the connection's own setting (so
    /// ask on a connection of the pool the write's transaction comes from).
    ///
    /// # Errors
    /// `DbError::QueryFailed` if a function is absent (a database below 149)
    /// or the read fails.
    pub async fn author_naming(
        conn: &mut sqlx::PgConnection,
        writer: Option<Uuid>,
        author: Uuid,
    ) -> Result<AuthorNaming, DbError> {
        if writer == Some(author) {
            return Ok(AuthorNaming::Admitted);
        }
        let (armed, enforced, writer_human, author_live_human, author_any_human): (
            bool,
            bool,
            Option<Uuid>,
            Option<Uuid>,
            Option<Uuid>,
        ) = sqlx::query_as(
            "SELECT public.epigraph_operator_binding_armed(), \
                    public.epigraph_operator_binding_enforced(), \
                    public.epigraph_human_of($1, true), \
                    public.epigraph_human_of($2, true), \
                    public.epigraph_human_of($2, false)",
        )
        .bind(writer)
        .bind(author)
        .fetch_one(&mut *conn)
        .await?;
        Ok(AuthorNamingFacts {
            armed,
            enforced,
            writer_human,
            author_live_human,
            author_any_human,
        }
        .verdict())
    }

    /// Create a new agent in the database
    ///
    /// Takes an `Acquire` so the agent row and its `agent.registered` event ride
    /// ONE connection — the caller's transaction when there is one. `&PgPool`
    /// implements `Acquire`, so every existing call site is unchanged.
    ///
    /// # Errors
    /// Returns `DbError::DuplicateKey` if an agent with the same public key already exists.
    /// Returns `DbError::QueryFailed` for other database errors.
    pub async fn create(pool: &PgPool, agent: &Agent) -> Result<Agent, DbError> {
        let mut conn = pool.acquire().await?;
        Self::create_conn(&mut conn, agent).await
    }

    /// [`Self::create`] on a connection the caller owns, so the `agents` row and
    /// its `agent.registered` event ride the caller's transaction. Concrete
    /// `&mut PgConnection` for the reason given on
    /// [`crate::ClaimRepository::create_with_id_if_absent_conn`].
    ///
    /// # Errors
    /// As [`Self::create`].
    pub async fn create_conn(
        conn: &mut sqlx::PgConnection,
        agent: &Agent,
    ) -> Result<Agent, DbError> {
        let id: Uuid = agent.id.into();
        let public_key = &agent.public_key;
        let display_name = agent.display_name.as_deref();
        let created_at = agent.created_at;

        let row = sqlx::query!(
            r#"
            INSERT INTO agents (id, public_key, display_name, created_at, updated_at, labels, orcid, ror_id)
            VALUES ($1, $2, $3, $4, $4, $5, $6, $7)
            RETURNING id, public_key, display_name, created_at, labels, orcid, ror_id
            "#,
            id,
            public_key.as_slice(),
            display_name,
            created_at,
            &agent.labels as &[String],
            agent.orcid.as_deref(),
            agent.ror_id.as_deref(),
        )
        .fetch_one(&mut *conn)
        .await
        .map_err(|err| {
            if let sqlx::Error::Database(ref db_err) = err {
                if db_err.is_unique_violation() {
                    return DbError::DuplicateKey {
                        entity: "Agent".to_string(),
                        constraint: db_err.constraint().map(str::to_owned),
                    };
                }
            }
            DbError::from(err)
        })?;

        Self::registered(
            conn,
            row.id,
            row.public_key,
            row.display_name,
            row.created_at,
            row.labels,
            row.orcid,
            row.ror_id,
        )
        .await
    }

    /// [`Self::create_conn`] for an agent whose `public_key` is derived from a
    /// PUBLIC seed: the row is stored with `key_kind =`
    /// [`KEY_KIND_SEED_DERIVED`], so [`Self::public_key_if_signer`] refuses
    /// its key (see the constant). Every other column, the duplicate-key mapping and the
    /// `agent.registered` event are exactly [`Self::create_conn`]'s.
    ///
    /// A runtime query (not `query!`), so the `.sqlx` offline cache of
    /// [`Self::create_conn`] is untouched. The application role may insert
    /// this kind: migration 077's `agents_provision` refuses only `derived`.
    ///
    /// # Errors
    /// As [`Self::create`].
    pub async fn create_seed_derived_conn(
        conn: &mut sqlx::PgConnection,
        agent: &Agent,
    ) -> Result<Agent, DbError> {
        Self::insert_seed_derived_conn(conn, agent, serde_json::json!({})).await
    }

    /// The INSERT of [`Self::create_seed_derived_conn`], with the row's
    /// `properties`.
    async fn insert_seed_derived_conn(
        conn: &mut sqlx::PgConnection,
        agent: &Agent,
        properties: serde_json::Value,
    ) -> Result<Agent, DbError> {
        type Row = (
            Uuid,
            Vec<u8>,
            Option<String>,
            DateTime<Utc>,
            Vec<String>,
            Option<String>,
            Option<String>,
        );
        let id: Uuid = agent.id.into();
        let row: Row = sqlx::query_as(
            "INSERT INTO agents (id, public_key, display_name, created_at, updated_at, labels, \
                                 orcid, ror_id, key_kind, properties) \
             VALUES ($1, $2, $3, $4, $4, $5, $6, $7, $8, $9) \
             RETURNING id, public_key, display_name, created_at, labels, orcid, ror_id",
        )
        .bind(id)
        .bind(agent.public_key.as_slice())
        .bind(agent.display_name.as_deref())
        .bind(agent.created_at)
        .bind(&agent.labels)
        .bind(agent.orcid.as_deref())
        .bind(agent.ror_id.as_deref())
        .bind(KEY_KIND_SEED_DERIVED)
        .bind(properties)
        .fetch_one(&mut *conn)
        .await
        .map_err(|err| {
            if let sqlx::Error::Database(ref db_err) = err {
                if db_err.is_unique_violation() {
                    return DbError::DuplicateKey {
                        entity: "Agent".to_string(),
                        constraint: db_err.constraint().map(str::to_owned),
                    };
                }
            }
            DbError::from(err)
        })?;
        let (id, public_key, display_name, created_at, labels, orcid, ror_id) = row;
        Self::registered(
            conn,
            id,
            public_key,
            display_name,
            created_at,
            labels,
            orcid,
            ror_id,
        )
        .await
    }

    /// The public node the server itself stored under `key`, a hash no private
    /// key is known for (`did_key::group_author_key` of a name,
    /// `did_key::group_organization_key`). Such a key is never proven, so
    /// `POST /api/v1/agents` stores no `seed-derived` row under it and a row of
    /// another kind is not the server's. When another row holds the key, the
    /// node is the one that records it as its [`STANDS_FOR_KEY`].
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn public_identifier_conn(
        conn: &mut sqlx::PgConnection,
        key: &[u8; 32],
    ) -> Result<Option<Uuid>, DbError> {
        let held: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM agents \
              WHERE public_key = $1 AND scope_group_id IS NULL AND key_kind = $2",
        )
        .bind(key.as_slice())
        .bind(KEY_KIND_SEED_DERIVED)
        .fetch_optional(&mut *conn)
        .await?;
        if held.is_some() {
            return Ok(held);
        }
        Ok(sqlx::query_scalar(
            "SELECT id FROM agents \
              WHERE properties @> $1 AND scope_group_id IS NULL AND key_kind = $2 \
              ORDER BY created_at, id LIMIT 1",
        )
        .bind(stands_for(key))
        .bind(KEY_KIND_SEED_DERIVED)
        .fetch_optional(&mut *conn)
        .await?)
    }

    /// Store `agent` as a public identifier ([`Self::create_seed_derived_conn`])
    /// under its key or, when another row holds that key, under the public half
    /// of a fresh keypair whose secret is dropped here, with the key it stands
    /// for recorded ([`STANDS_FOR_KEY`]). [`Self::public_identifier_conn`] finds
    /// it either way.
    ///
    /// Two calls at once for one held key would store two nodes: call it under
    /// the name's lock, after looking again.
    ///
    /// # Errors
    /// As [`Self::create_seed_derived_conn`].
    pub async fn create_public_identifier_conn(
        conn: &mut sqlx::PgConnection,
        mut agent: Agent,
    ) -> Result<Uuid, DbError> {
        use sqlx::Acquire;
        let mut sp = conn.begin().await?;
        match Self::create_seed_derived_conn(&mut sp, &agent).await {
            Ok(created) => {
                sp.commit().await?;
                return Ok(created.id.into());
            }
            Err(DbError::DuplicateKey { .. }) => sp.rollback().await?,
            Err(e) => return Err(e),
        }
        let properties = stands_for(&agent.public_key);
        agent.public_key = epigraph_crypto::AgentSigner::generate().public_key();
        Ok(Self::insert_seed_derived_conn(conn, &agent, properties)
            .await?
            .id
            .into())
    }

    /// The public node of the organization `org_name`, and whether this call
    /// created it. The node is stored under a key of the organization's own
    /// (`did_key::group_organization_key`), by the name's
    /// `did_key::author_name_identity`.
    ///
    /// A node from before that key was used here is under the key derived from
    /// `org:<name>`, which is one key for several names and an author's key for
    /// others: it is taken only when it is an identifier labelled
    /// `organization` and nothing else, that has exactly this name and no ROR id
    /// or ORCID, as the server stored it.
    ///
    /// # Errors
    /// As [`Self::create_seed_derived_conn`], or `DbError::QueryFailed` if a
    /// read or the lock fails.
    pub async fn find_or_create_public_organization_conn(
        conn: &mut sqlx::PgConnection,
        org_name: &str,
    ) -> Result<(Uuid, bool), DbError> {
        use epigraph_crypto::did_key;
        let stored = format!("org:{}", did_key::author_name_identity(org_name));
        let key = did_key::group_organization_key(org_name);
        if let Some(id) = Self::public_organization_conn(conn, &key, &stored).await? {
            return Ok((id, false));
        }
        // Another request may be creating it: wait for that one, and look again.
        let lock = crate::repos::IngestAuthorRepository::name_lock(None, &stored);
        crate::repos::IngestAuthorRepository::lock_identities_conn(conn, &[lock]).await?;
        if let Some(id) = Self::public_organization_conn(conn, &key, &stored).await? {
            return Ok((id, false));
        }
        let mut agent = Agent::new(key, Some(stored));
        agent.labels = vec!["organization".to_string()];
        Ok((
            Self::create_public_identifier_conn(conn, agent).await?,
            true,
        ))
    }

    async fn public_organization_conn(
        conn: &mut sqlx::PgConnection,
        key: &[u8; 32],
        stored: &str,
    ) -> Result<Option<Uuid>, DbError> {
        if let Some(id) = Self::public_identifier_conn(conn, key).await? {
            return Ok(Some(id));
        }
        let derived = epigraph_crypto::did_key::keypair_from_name(stored).public_key();
        Ok(sqlx::query_scalar(
            "SELECT id FROM agents \
              WHERE public_key = $1 AND scope_group_id IS NULL AND key_kind = $2 \
                AND display_name = $3 AND labels = ARRAY['organization'] \
                AND ror_id IS NULL AND orcid IS NULL",
        )
        .bind(derived.as_slice())
        .bind(KEY_KIND_SEED_DERIVED)
        .bind(stored)
        .fetch_optional(&mut *conn)
        .await?)
    }

    /// The id of `owner_group_id`'s own author node for the name whose
    /// name-derived key (`did_key_for_author(None, name)`) is `name_key`
    /// (migration 405), or `None` when the group has none, or the session on
    /// `conn` cannot read it.
    ///
    /// A `team` or `private` document ingest's author is this node, never the
    /// public node that holds `name_key` as its `public_key`: that row is
    /// world-readable, so crediting it from a non-public ingest would tie the
    /// name to the ingest for every reader.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    pub async fn group_author_id_conn(
        conn: &mut sqlx::PgConnection,
        owner_group_id: Uuid,
        name_key: &[u8; 32],
    ) -> Result<Option<Uuid>, DbError> {
        Ok(sqlx::query_scalar(
            "SELECT id FROM agents WHERE scope_group_id = $1 AND scoped_name_key = $2",
        )
        .bind(owner_group_id)
        .bind(name_key.as_slice())
        .fetch_optional(&mut *conn)
        .await?)
    }

    /// Create (or find, when a concurrent ingest just created it)
    /// `owner_group_id`'s own author node for `display_name`, whose
    /// name-derived key is `name_key` (migration 405), and return its id.
    ///
    /// The row is scoped to `owner_group_id` (`agents.scope_group_id`): only
    /// that group's members read it, and the session on `conn` must write
    /// that group (405's `agents_scoped_row_writable`). It keeps `name_key` in
    /// `scoped_name_key`, unique per group, and NOT as its `public_key`
    /// (001's `UNIQUE (public_key)` holds the public node of that name). Its
    /// `public_key` is the public half of a freshly generated keypair whose
    /// secret is dropped here, stored as [`KEY_KIND_SEED_DERIVED`] (not a
    /// verifier): a key computable from the name and the group would let any
    /// caller probe, by a unique violation on `POST /api/v1/agents`, whether a
    /// group holds a private author of that name.
    ///
    /// Unlike [`Self::create_seed_derived_conn`], no `agent.registered` event
    /// is published: the event log is listed to every reader and its payload
    /// carries the name.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if a query fails, including a row
    /// security refusal (`42501`) for a group the session does not write.
    pub async fn create_group_author_conn(
        conn: &mut sqlx::PgConnection,
        owner_group_id: Uuid,
        name_key: &[u8; 32],
        display_name: &str,
    ) -> Result<Uuid, DbError> {
        Self::insert_group_node_conn(conn, owner_group_id, name_key, display_name, &[])
            .await
            .map(|(id, _)| id)
    }

    /// `owner_group_id`'s own node for the organization `org_name`, created
    /// when the group has none, and whether this call created it: what a
    /// non-public claim's affiliation names instead of the public node. The
    /// row is [`Self::create_group_author_conn`]'s, labelled `organization`
    /// and named `org:<name identity>` as the public one is, with no
    /// `agent.registered` event.
    ///
    /// # Errors
    /// As [`Self::create_group_author_conn`].
    pub async fn find_or_create_group_organization_conn(
        conn: &mut sqlx::PgConnection,
        owner_group_id: Uuid,
        org_name: &str,
    ) -> Result<(Uuid, bool), DbError> {
        let key = epigraph_crypto::did_key::group_organization_key(org_name);
        let name = format!(
            "org:{}",
            epigraph_crypto::did_key::author_name_identity(org_name)
        );
        Self::insert_group_node_conn(conn, owner_group_id, &key, &name, &["organization"]).await
    }

    /// The one INSERT behind the two above: the node's id, and whether this
    /// call inserted it.
    async fn insert_group_node_conn(
        conn: &mut sqlx::PgConnection,
        owner_group_id: Uuid,
        scoped_key: &[u8; 32],
        display_name: &str,
        labels: &[&str],
    ) -> Result<(Uuid, bool), DbError> {
        let public_key = epigraph_crypto::AgentSigner::generate().public_key();
        let inserted: Option<Uuid> = sqlx::query_scalar(
            "INSERT INTO agents (id, public_key, display_name, key_kind, \
                                 scope_group_id, scoped_name_key, labels) \
             VALUES ($1, $2, $3, $4, $5, $6, $7::text[]) \
             ON CONFLICT (scope_group_id, scoped_name_key) \
                WHERE scope_group_id IS NOT NULL DO NOTHING \
             RETURNING id",
        )
        .bind(Uuid::new_v4())
        .bind(public_key.as_slice())
        .bind(display_name)
        .bind(KEY_KIND_SEED_DERIVED)
        .bind(owner_group_id)
        .bind(scoped_key.as_slice())
        .bind(labels)
        .fetch_optional(&mut *conn)
        .await?;
        match inserted {
            Some(id) => Ok((id, true)),
            None => Self::group_author_id_conn(conn, owner_group_id, scoped_key)
                .await?
                .map(|id| (id, false))
                .ok_or_else(|| DbError::InvalidData {
                    reason: format!(
                        "group {owner_group_id}'s node for this name was neither inserted nor \
                         readable"
                    ),
                }),
        }
    }

    /// [`Self::create`] for a process's own SIGNER, stored with an explicit
    /// `agent_type` instead of migration 001's `'human'` default (backlog
    /// 9d4673a0). See [`SignerAgentType`].
    ///
    /// # Errors
    /// As [`Self::create`].
    pub async fn create_signer(
        pool: &PgPool,
        agent: &Agent,
        agent_type: SignerAgentType,
    ) -> Result<Agent, DbError> {
        let mut conn = pool.acquire().await?;
        Self::create_signer_conn(&mut conn, agent, agent_type).await
    }

    /// [`Self::create_conn`] with `agent_type` bound (backlog 9d4673a0). Every
    /// other column, the duplicate-key mapping and the `agent.registered`
    /// event are exactly [`Self::create_conn`]'s; `key_kind` keeps its
    /// `'ed25519'` default, which 077's `agents_provision` admits.
    ///
    /// The type is set at INSERT because it cannot be set after: migration
    /// 118 grants the application role UPDATE on the profile columns only,
    /// never `agent_type`. A runtime query (not `query!`), so the `.sqlx`
    /// offline cache of [`Self::create_conn`] is untouched.
    ///
    /// # Errors
    /// As [`Self::create`].
    pub async fn create_signer_conn(
        conn: &mut sqlx::PgConnection,
        agent: &Agent,
        agent_type: SignerAgentType,
    ) -> Result<Agent, DbError> {
        type Row = (
            Uuid,
            Vec<u8>,
            Option<String>,
            DateTime<Utc>,
            Vec<String>,
            Option<String>,
            Option<String>,
        );
        let id: Uuid = agent.id.into();
        let row: Row = sqlx::query_as(
            "INSERT INTO agents (id, public_key, display_name, created_at, updated_at, labels, \
                                 orcid, ror_id, agent_type) \
             VALUES ($1, $2, $3, $4, $4, $5, $6, $7, $8) \
             RETURNING id, public_key, display_name, created_at, labels, orcid, ror_id",
        )
        .bind(id)
        .bind(agent.public_key.as_slice())
        .bind(agent.display_name.as_deref())
        .bind(agent.created_at)
        .bind(&agent.labels)
        .bind(agent.orcid.as_deref())
        .bind(agent.ror_id.as_deref())
        .bind(agent_type.as_str())
        .fetch_one(&mut *conn)
        .await
        .map_err(|err| {
            if let sqlx::Error::Database(ref db_err) = err {
                if db_err.is_unique_violation() {
                    return DbError::DuplicateKey {
                        entity: "Agent".to_string(),
                        constraint: db_err.constraint().map(str::to_owned),
                    };
                }
            }
            DbError::from(err)
        })?;
        let (id, public_key, display_name, created_at, labels, orcid, ror_id) = row;
        Self::registered(
            conn,
            id,
            public_key,
            display_name,
            created_at,
            labels,
            orcid,
            ror_id,
        )
        .await
    }

    /// The tail the inserts share: the `agent.registered` event on the
    /// caller's connection, and the returned [`Agent`].
    #[allow(clippy::too_many_arguments)]
    async fn registered(
        conn: &mut sqlx::PgConnection,
        id: Uuid,
        public_key: Vec<u8>,
        display_name: Option<String>,
        created_at: DateTime<Utc>,
        labels: Vec<String>,
        orcid: Option<String>,
        ror_id: Option<String>,
    ) -> Result<Agent, DbError> {
        // Convert BYTEA to [u8; 32]
        let public_key: [u8; 32] = public_key.try_into().map_err(|_| DbError::InvalidData {
            reason: "public_key is not 32 bytes".to_string(),
        })?;

        // Fire-and-forget agent.registered event (closes #61). The event log
        // is a separate observability surface and must not roll back the agent
        // on failure — and once the caller can hand us a transaction, "must not
        // roll back" needs a SAVEPOINT rather than a swallowed error, or the
        // failure is merely DEFERRED to a COMMIT that PostgreSQL answers with
        // `ROLLBACK` and no error at all. `publish_or_log_conn` takes it.
        let _ = crate::repos::EventRepository::publish_or_log_conn(
            &mut *conn,
            "agent.registered",
            Some(id),
            &serde_json::json!({
                "agent_id": id,
                "display_name": display_name,
                "public_key": public_key.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            }),
        )
        .await;

        Ok(Agent::with_id(
            AgentId::from_uuid(id),
            public_key,
            display_name,
            created_at,
            labels,
            orcid,
            ror_id,
        ))
    }

    /// Find an agent by public key, else create it. Idempotent on `public_key`.
    ///
    /// Returns the resolved agent and `true` if it was freshly created, `false`
    /// if an existing row was found. Assumes the only realistic unique collision
    /// is `agents_public_key_unique` (the `id` is a fresh UUID). Narrow this
    /// match if a future migration adds another unique constraint on `agents`.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if a lookup or insert fails for reasons
    /// other than the public-key uniqueness race, and `DbError::InvalidData`
    /// if a raced-in row cannot be re-found after a `DuplicateKey`.
    #[instrument(skip(pool, agent))]
    pub async fn create_or_get(pool: &PgPool, agent: &Agent) -> Result<(Agent, bool), DbError> {
        if let Some(existing) = Self::get_by_public_key(pool, &agent.public_key).await? {
            return Ok((existing, false));
        }
        match Self::create(pool, agent).await {
            Ok(created) => Ok((created, true)),
            Err(DbError::DuplicateKey { .. }) => {
                // Lost a concurrent registration race — re-find.
                match Self::get_by_public_key(pool, &agent.public_key).await? {
                    Some(existing) => Ok((existing, false)),
                    None => Err(DbError::InvalidData {
                        reason: "agent disappeared after DuplicateKey".to_string(),
                    }),
                }
            }
            Err(e) => Err(e),
        }
    }

    /// [`Self::create_or_get`], except that a NEW row is stored with
    /// `key_kind =` [`KEY_KIND_SEED_DERIVED`] when `seed_derived`
    /// ([`Self::create_seed_derived_conn`]): the caller declares that the key
    /// is derived from a public seed and so is NOT a signature verifier
    /// (backlog 57943a39). `false` is exactly [`Self::create_or_get`].
    ///
    /// A find-hit returns the existing row UNCHANGED, whatever its kind: the
    /// application role may not update `key_kind` (migration 118), and a
    /// caller's declaration must not demote, or promote, a row someone else
    /// registered. Re-marking an existing row is an operator task; a
    /// declaration that finds a row of another kind logs a warning naming it.
    ///
    /// Runs on the caller's connection, usually its transaction: the INSERT is
    /// in a SAVEPOINT, so a lost race leaves that transaction usable for the
    /// re-find.
    ///
    /// # Errors
    /// As [`Self::create_or_get`].
    pub async fn create_or_get_declaring_conn(
        conn: &mut sqlx::PgConnection,
        agent: &Agent,
        seed_derived: bool,
    ) -> Result<(Agent, bool), DbError> {
        use sqlx::Acquire;
        if let Some(existing) = Self::get_by_public_key(&mut *conn, &agent.public_key).await? {
            if seed_derived {
                // Ignored, but never silently: an author registered before
                // `seed-derived` existed is still a live signer, and only the
                // operator repair (re-mark, revoke its client) closes it.
                let kind = Self::key_kind_of_public_key(&mut *conn, &agent.public_key).await?;
                if kind.as_deref() != Some(KEY_KIND_SEED_DERIVED) {
                    tracing::warn!(
                        agent_id = %existing.id.as_uuid(),
                        stored_key_kind = kind.as_deref().unwrap_or("?"),
                        "seed-derived declaration NOT applied: the key is already registered \
                         under another key_kind; re-marking it is an operator task (backlog \
                         57943a39)"
                    );
                }
            }
            return Ok((existing, false));
        }
        let mut sp = conn.begin().await?;
        let inserted = if seed_derived {
            Self::create_seed_derived_conn(&mut sp, agent).await
        } else {
            Self::create_conn(&mut sp, agent).await
        };
        match inserted {
            Ok(created) => {
                sp.commit().await?;
                Ok((created, true))
            }
            Err(DbError::DuplicateKey { .. }) => {
                // Lost a concurrent registration race: re-find.
                sp.rollback().await?;
                match Self::get_by_public_key(&mut *conn, &agent.public_key).await? {
                    Some(existing) => Ok((existing, false)),
                    None => Err(DbError::InvalidData {
                        reason: "agent disappeared after DuplicateKey".to_string(),
                    }),
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Get an agent by ID
    ///
    /// # Tenancy: takes an executor, and deliberately takes no `Viewer`
    ///
    /// Widened from `&PgPool` to `E: PgExecutor` by conversion shard 5 so that
    /// the five `routes/political.rs` handlers which called it alongside a
    /// viewer-spliced `PoliticalRepository` read could run BOTH statements on
    /// one viewer-stamped connection (the module is deleted, backlog bd13e0e0;
    /// `routes/agents.rs::epistemic_profile` still does this with
    /// `AgentProfileRepository`). The SQL, its binds and the projected row shape
    /// are unchanged; nothing else about this function was re-derived.
    ///
    /// **MOTIVATION IS NOT REACH, and the reach is wider than the motivation.**
    /// Those five handlers are why the signature moved; they are not the whole
    /// caller set. Ten other PRODUCTION call sites, across six files — four in
    /// `routes/agents.rs`, two in `routes/crud.rs`, and one each in
    /// `routes/claims.rs`, `routes/submit.rs`, `routes/webhooks.rs` (inside
    /// `agent_principal_exists`, a file under a standing do-not-convert hold)
    /// and `epigraph-engine/src/export/prov.rs` — were NOT touched and continue
    /// to pass a `&PgPool`, which still satisfies `E: PgExecutor<'e>`. So no
    /// caller changed behaviour and none needed editing; the count is stated
    /// because this doc is the tree's explanation of why the signature moved,
    /// and a motivation read as an inventory understates what the widening
    /// reaches.
    ///
    /// It has no `Viewer` because there is nothing on `agents` for one to
    /// narrow, and that is a deliberate schema decision rather than an
    /// oversight. `migrations/077_rls_policies.sql` §9 creates
    /// `agents_identity ON public.agents FOR SELECT TO PUBLIC USING (true)` and
    /// states the reason in the migration itself: `agents.id` / `display_name` /
    /// `public_key` "must render authorship on public claims, so the ROW is
    /// universally readable and PostgreSQL has no column-level RLS to narrow
    /// it." That migration names THIS function explicitly among the ones which
    /// "take no `Viewer` and return the full row". The compensating projection —
    /// the name and `properties`, `orcid`, `ror_id` gated by migration 309's
    /// disclosure rule — is applied by every caller that serializes the row
    /// (`epigraph_db::redact_agent` / `AgentDisclosureRepository::disclosure`),
    /// and `agent_name_disclosure_lint.rs` lists the callers it reviewed.
    /// Stamping the session GUCs on this read changes no row either way; the
    /// value of the widening is entirely in the SIBLING statement it lets share
    /// the connection.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor))]
    pub async fn get_by_id<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        id: AgentId,
    ) -> Result<Option<Agent>, DbError> {
        let uuid: Uuid = id.into();

        let row = sqlx::query!(
            r#"
            SELECT id, public_key, display_name, created_at, labels, orcid, ror_id
            FROM agents
            WHERE id = $1
            "#,
            uuid
        )
        .fetch_optional(executor)
        .await?;

        match row {
            Some(row) => {
                let public_key: [u8; 32] =
                    row.public_key
                        .try_into()
                        .map_err(|_| DbError::InvalidData {
                            reason: "public_key is not 32 bytes".to_string(),
                        })?;

                Ok(Some(Agent::with_id(
                    AgentId::from_uuid(row.id),
                    public_key,
                    row.display_name,
                    row.created_at,
                    row.labels,
                    row.orcid,
                    row.ror_id,
                )))
            }
            None => Ok(None),
        }
    }

    /// The author record that `id` was merged into (migration 476), at the end
    /// of its chain of merges in force; `None` when it was not merged, and to
    /// a session that may not read both records.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    pub async fn merged_into<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        id: Uuid,
    ) -> Result<Option<Uuid>, DbError> {
        Ok(
            sqlx::query_scalar("SELECT public.epigraph_agent_merged_into($1)")
                .bind(id)
                .fetch_one(executor)
                .await?,
        )
    }

    /// Get an agent by their public key
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    pub async fn get_by_public_key<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        public_key: &[u8; 32],
    ) -> Result<Option<Agent>, DbError> {
        let row = sqlx::query!(
            r#"
            SELECT id, public_key, display_name, created_at, labels, orcid, ror_id
            FROM agents
            WHERE public_key = $1
            "#,
            public_key.as_slice()
        )
        .fetch_optional(executor)
        .await?;

        match row {
            Some(row) => {
                let public_key: [u8; 32] =
                    row.public_key
                        .try_into()
                        .map_err(|_| DbError::InvalidData {
                            reason: "public_key is not 32 bytes".to_string(),
                        })?;

                Ok(Some(Agent::with_id(
                    AgentId::from_uuid(row.id),
                    public_key,
                    row.display_name,
                    row.created_at,
                    row.labels,
                    row.orcid,
                    row.ror_id,
                )))
            }
            None => Ok(None),
        }
    }

    /// Get an agent by ORCID identifier
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn get_by_orcid(pool: &PgPool, orcid: &str) -> Result<Option<Agent>, DbError> {
        let row = sqlx::query!(
            r#"
            SELECT id, public_key, display_name, created_at, labels, orcid, ror_id
            FROM agents
            WHERE orcid = $1
            "#,
            orcid
        )
        .fetch_optional(pool)
        .await?;

        match row {
            Some(row) => {
                let public_key: [u8; 32] =
                    row.public_key
                        .try_into()
                        .map_err(|_| DbError::InvalidData {
                            reason: "public_key is not 32 bytes".to_string(),
                        })?;

                Ok(Some(Agent::with_id(
                    AgentId::from_uuid(row.id),
                    public_key,
                    row.display_name,
                    row.created_at,
                    row.labels,
                    row.orcid,
                    row.ror_id,
                )))
            }
            None => Ok(None),
        }
    }

    /// Get an agent by ROR identifier
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn get_by_ror_id(pool: &PgPool, ror_id: &str) -> Result<Option<Agent>, DbError> {
        let row = sqlx::query!(
            r#"
            SELECT id, public_key, display_name, created_at, labels, orcid, ror_id
            FROM agents
            WHERE ror_id = $1
            "#,
            ror_id
        )
        .fetch_optional(pool)
        .await?;

        match row {
            Some(row) => {
                let public_key: [u8; 32] =
                    row.public_key
                        .try_into()
                        .map_err(|_| DbError::InvalidData {
                            reason: "public_key is not 32 bytes".to_string(),
                        })?;

                Ok(Some(Agent::with_id(
                    AgentId::from_uuid(row.id),
                    public_key,
                    row.display_name,
                    row.created_at,
                    row.labels,
                    row.orcid,
                    row.ror_id,
                )))
            }
            None => Ok(None),
        }
    }

    /// Update an agent's display name, labels, orcid, and ror_id
    ///
    /// # Errors
    /// Returns `DbError::NotFound` if the agent doesn't exist, or if row
    /// security does not let this session update it (`agents_self_update`
    /// admits an application session to its own principal's row only).
    /// Returns `DbError::QueryFailed` for other database errors.
    #[instrument(skip(executor, agent))]
    pub async fn update<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        agent: &Agent,
    ) -> Result<Agent, DbError> {
        let id: Uuid = agent.id.into();
        let display_name = agent.display_name.as_deref();

        let row = sqlx::query!(
            r#"
            UPDATE agents
            SET display_name = $2, labels = $3, orcid = $4, ror_id = $5, updated_at = NOW()
            WHERE id = $1
            RETURNING id, public_key, display_name, created_at, labels, orcid, ror_id
            "#,
            id,
            display_name,
            &agent.labels as &[String],
            agent.orcid.as_deref(),
            agent.ror_id.as_deref(),
        )
        .fetch_optional(executor)
        .await?;

        match row {
            Some(row) => {
                let public_key: [u8; 32] =
                    row.public_key
                        .try_into()
                        .map_err(|_| DbError::InvalidData {
                            reason: "public_key is not 32 bytes".to_string(),
                        })?;

                Ok(Agent::with_id(
                    AgentId::from_uuid(row.id),
                    public_key,
                    row.display_name,
                    row.created_at,
                    row.labels,
                    row.orcid,
                    row.ror_id,
                ))
            }
            None => Err(DbError::NotFound {
                entity: "Agent".to_string(),
                id,
            }),
        }
    }

    /// Delete an agent by ID
    ///
    /// Detaches any `events.actor_id` references first (sets them to NULL)
    /// so the audit log outlives the deleted agent. Without this step the
    /// `events_actor_id_fkey` FK would block agent deletion any time the
    /// agent had logged a `tool.invoked`, `agent.registered`, or
    /// `claim.created` event — see #61 wiring.
    ///
    /// A privileged act: on the application role the detach is refused (42501;
    /// `events` is append-only for it since migration 189), and `agents` has no
    /// DELETE policy for it either.
    ///
    /// # Returns
    /// Returns `true` if the agent was deleted, `false` if it didn't exist.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn delete(pool: &PgPool, id: AgentId) -> Result<bool, DbError> {
        let uuid: Uuid = id.into();

        let mut tx = pool.begin().await?;

        // Audit log outlives the agent: NULL out `actor_id` references
        // before deleting, otherwise the FK fires.
        sqlx::query!(
            "UPDATE events SET actor_id = NULL WHERE actor_id = $1",
            uuid
        )
        .execute(&mut *tx)
        .await?;

        let result = sqlx::query!(
            r#"
            DELETE FROM agents
            WHERE id = $1
            "#,
            uuid
        )
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        Ok(result.rows_affected() > 0)
    }

    /// List agents with pagination
    ///
    /// # Arguments
    /// * `pool` - Database connection pool
    /// * `limit` - Maximum number of agents to return
    /// * `offset` - Number of agents to skip
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn list<'e, E: sqlx::PgExecutor<'e>>(
        pool: E,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<Agent>, DbError> {
        let rows = sqlx::query!(
            r#"
            SELECT id, public_key, display_name, created_at, labels, orcid, ror_id
            FROM agents
            ORDER BY created_at DESC
            LIMIT $1 OFFSET $2
            "#,
            limit,
            offset
        )
        .fetch_all(pool)
        .await?;

        let mut agents = Vec::with_capacity(rows.len());

        for row in rows {
            let public_key: [u8; 32] =
                row.public_key
                    .try_into()
                    .map_err(|_| DbError::InvalidData {
                        reason: "public_key is not 32 bytes".to_string(),
                    })?;

            agents.push(Agent::with_id(
                AgentId::from_uuid(row.id),
                public_key,
                row.display_name,
                row.created_at,
                row.labels,
                row.orcid,
                row.ror_id,
            ));
        }

        Ok(agents)
    }

    /// List agents filtered by label with pagination
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn list_by_label<'e, E: sqlx::PgExecutor<'e>>(
        pool: E,
        label: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<Agent>, DbError> {
        let rows = sqlx::query!(
            r#"
            SELECT id, public_key, display_name, created_at, labels, orcid, ror_id
            FROM agents
            WHERE $1 = ANY(labels)
            ORDER BY created_at DESC
            LIMIT $2 OFFSET $3
            "#,
            label,
            limit,
            offset
        )
        .fetch_all(pool)
        .await?;

        let mut agents = Vec::with_capacity(rows.len());
        for row in rows {
            let public_key: [u8; 32] =
                row.public_key
                    .try_into()
                    .map_err(|_| DbError::InvalidData {
                        reason: "public_key is not 32 bytes".to_string(),
                    })?;

            agents.push(Agent::with_id(
                AgentId::from_uuid(row.id),
                public_key,
                row.display_name,
                row.created_at,
                row.labels,
                row.orcid,
                row.ror_id,
            ));
        }

        Ok(agents)
    }

    /// Count total number of agents
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn count<'e, E: sqlx::PgExecutor<'e>>(pool: E) -> Result<i64, DbError> {
        let row = sqlx::query!(
            r#"
            SELECT COUNT(*) as count
            FROM agents
            "#
        )
        .fetch_one(pool)
        .await?;

        Ok(row.count.unwrap_or(0))
    }

    /// Count agents with a specific label
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn count_by_label<'e, E: sqlx::PgExecutor<'e>>(
        pool: E,
        label: &str,
    ) -> Result<i64, DbError> {
        let row = sqlx::query!(
            r#"
            SELECT COUNT(*) as count
            FROM agents
            WHERE $1 = ANY(labels)
            "#,
            label
        )
        .fetch_one(pool)
        .await?;

        Ok(row.count.unwrap_or(0))
    }

    // ─── Identity / capability queries ───────────────────────────────────────

    /// Fetch an agent together with its role, state, and capability flags in a
    /// single JOIN query.
    ///
    /// Returns `None` when no agent with the given ID exists.
    ///
    /// Uses a runtime query (not `sqlx::query!`) because the LEFT JOIN makes
    /// capability columns nullable in a way that requires live DB introspection
    /// for the compile-time macro, which is unavailable under SQLX_OFFLINE=true.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn get_with_identity(
        pool: &PgPool,
        id: AgentId,
    ) -> Result<Option<AgentIdentityRow>, DbError> {
        use sqlx::Row as _;

        let uuid: Uuid = id.into();

        let row = sqlx::query(
            r#"
            SELECT
                a.id,
                a.public_key,
                a.display_name,
                a.created_at,
                a.labels,
                a.orcid,
                a.ror_id,
                a.role,
                a.state,
                a.state_reason,
                a.parent_agent_id,
                a.metadata,
                a.rate_limit_rpm,
                a.concurrency_limit,
                ac.can_submit_claims,
                ac.can_provide_evidence,
                ac.can_challenge_claims,
                ac.can_invoke_tools,
                ac.can_spawn_agents,
                ac.can_modify_policies,
                ac.privileged_access
            FROM agents a
            LEFT JOIN agent_capabilities ac ON ac.agent_id = a.id
            WHERE a.id = $1
            "#,
        )
        .bind(uuid)
        .fetch_optional(pool)
        .await?;

        match row {
            None => Ok(None),
            Some(r) => Ok(Some(AgentIdentityRow {
                id: r.try_get("id")?,
                public_key: r.try_get("public_key")?,
                display_name: r.try_get("display_name")?,
                created_at: r.try_get("created_at")?,
                labels: r.try_get("labels")?,
                orcid: r.try_get("orcid")?,
                ror_id: r.try_get("ror_id")?,
                role: r.try_get("role")?,
                state: r.try_get("state")?,
                state_reason: r.try_get("state_reason")?,
                parent_agent_id: r.try_get("parent_agent_id")?,
                metadata: r.try_get("metadata")?,
                rate_limit_rpm: r.try_get("rate_limit_rpm")?,
                concurrency_limit: r.try_get("concurrency_limit")?,
                can_submit_claims: r.try_get("can_submit_claims")?,
                can_provide_evidence: r.try_get("can_provide_evidence")?,
                can_challenge_claims: r.try_get("can_challenge_claims")?,
                can_invoke_tools: r.try_get("can_invoke_tools")?,
                can_spawn_agents: r.try_get("can_spawn_agents")?,
                can_modify_policies: r.try_get("can_modify_policies")?,
                privileged_access: r.try_get("privileged_access")?,
            })),
        }
    }

    /// Update the role column for an agent.
    ///
    /// # Errors
    /// Returns `DbError::NotFound` if no agent with the given ID exists.
    /// Returns `DbError::QueryFailed` for other database errors.
    #[instrument(skip(pool))]
    pub async fn update_role(pool: &PgPool, id: AgentId, role: &str) -> Result<(), DbError> {
        let uuid: Uuid = id.into();

        let result = sqlx::query(
            r#"
            UPDATE agents
            SET role = $2, updated_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(uuid)
        .bind(role)
        .execute(pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(DbError::NotFound {
                entity: "Agent".to_string(),
                id: uuid,
            });
        }

        Ok(())
    }

    /// Atomically transition an agent's state.
    ///
    /// The method:
    /// 1. Reads the current state inside a transaction.
    /// 2. Inserts a row into `agent_state_history` recording the transition.
    /// 3. Updates `agents.state` and `agents.state_reason`.
    ///
    /// # Arguments
    /// * `id` — the agent being transitioned
    /// * `new_state` — target state string (e.g. `"suspended"`)
    /// * `reason_json` — optional JSON blob describing the reason
    /// * `changed_by` — the agent (or operator) that initiated the change
    ///
    /// # Errors
    /// Returns `DbError::NotFound` if no agent with the given ID exists.
    /// Returns `DbError::QueryFailed` for other database errors.
    #[instrument(skip(pool, reason_json))]
    pub async fn update_state(
        pool: &PgPool,
        id: AgentId,
        new_state: &str,
        reason_json: Option<JsonValue>,
        changed_by: Option<AgentId>,
    ) -> Result<(), DbError> {
        use sqlx::Row as _;

        let uuid: Uuid = id.into();
        let changed_by_uuid: Option<Uuid> = changed_by.map(Into::into);

        let mut tx = pool.begin().await?;

        // 1. Fetch the current state (also validates the agent exists).
        let current = sqlx::query(r#"SELECT state FROM agents WHERE id = $1 FOR UPDATE"#)
            .bind(uuid)
            .fetch_optional(&mut *tx)
            .await?;

        let current_state: String = match current {
            Some(row) => row.try_get("state")?,
            None => {
                tx.rollback().await.ok();
                return Err(DbError::NotFound {
                    entity: "Agent".to_string(),
                    id: uuid,
                });
            }
        };

        // 2. Record the transition.
        sqlx::query(
            r#"
            INSERT INTO agent_state_history
                (agent_id, previous_state, new_state, reason, changed_by)
            VALUES ($1, $2, $3, $4, $5)
            "#,
        )
        .bind(uuid)
        .bind(&current_state)
        .bind(new_state)
        .bind(&reason_json)
        .bind(changed_by_uuid)
        .execute(&mut *tx)
        .await?;

        // 3. Apply the new state.
        sqlx::query(
            r#"
            UPDATE agents
            SET state = $2, state_reason = $3, updated_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(uuid)
        .bind(new_state)
        .bind(&reason_json)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    /// Upsert the capability flags for an agent.
    ///
    /// Inserts a new row or updates all capability columns if one already
    /// exists (`ON CONFLICT … DO UPDATE`).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool, capabilities))]
    pub async fn update_capabilities(
        pool: &PgPool,
        agent_id: AgentId,
        capabilities: &AgentCapabilitiesRow,
    ) -> Result<(), DbError> {
        let uuid: Uuid = agent_id.into();

        sqlx::query(
            r#"
            INSERT INTO agent_capabilities (
                agent_id,
                can_submit_claims,
                can_provide_evidence,
                can_challenge_claims,
                can_invoke_tools,
                can_spawn_agents,
                can_modify_policies,
                privileged_access
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            ON CONFLICT (agent_id) DO UPDATE
            SET can_submit_claims    = EXCLUDED.can_submit_claims,
                can_provide_evidence = EXCLUDED.can_provide_evidence,
                can_challenge_claims = EXCLUDED.can_challenge_claims,
                can_invoke_tools     = EXCLUDED.can_invoke_tools,
                can_spawn_agents     = EXCLUDED.can_spawn_agents,
                can_modify_policies  = EXCLUDED.can_modify_policies,
                privileged_access    = EXCLUDED.privileged_access,
                updated_at           = NOW()
            "#,
        )
        .bind(uuid)
        .bind(capabilities.can_submit_claims)
        .bind(capabilities.can_provide_evidence)
        .bind(capabilities.can_challenge_claims)
        .bind(capabilities.can_invoke_tools)
        .bind(capabilities.can_spawn_agents)
        .bind(capabilities.can_modify_policies)
        .bind(capabilities.privileged_access)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Merge LLM-identity provenance into an agent's `properties` JSONB.
    ///
    /// Sets `llm_model`, `llm_prompt_hash`, and `source = "mcp-llm-agent"`.
    /// The `properties || $2::jsonb` concatenation MERGES the object: keys
    /// already present in `properties` but absent from the patch survive; only
    /// the three keys here are added/overwritten. This never clobbers the full
    /// blob (unlike `SET properties = $2`).
    ///
    /// Deliberately separate from `create()` per the repo blast-radius rule:
    /// `create()` has many callers and must not learn about LLM identity.
    ///
    /// Idempotent: re-running with the same values yields the same properties.
    ///
    /// # Errors
    /// Returns `DbError::NotFound` if no agent with the given ID exists.
    /// Returns `DbError::QueryFailed` for other database errors.
    #[instrument(skip(pool))]
    pub async fn set_llm_properties(
        pool: &PgPool,
        agent_id: Uuid,
        model: &str,
        prompt_hash: &str,
    ) -> Result<(), DbError> {
        let patch = serde_json::json!({
            "llm_model": model,
            "llm_prompt_hash": prompt_hash,
            "source": "mcp-llm-agent",
        });

        let result = sqlx::query!(
            r#"
            UPDATE agents
            SET properties = properties || $2::jsonb, updated_at = NOW()
            WHERE id = $1
            "#,
            agent_id,
            patch,
        )
        .execute(pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(DbError::NotFound {
                entity: "Agent".to_string(),
                id: agent_id,
            });
        }

        Ok(())
    }

    /// Return all agents with a given role value.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn find_by_role(pool: &PgPool, role: &str) -> Result<Vec<Agent>, DbError> {
        use sqlx::Row as _;

        let rows = sqlx::query(
            r#"
            SELECT id, public_key, display_name, created_at, labels, orcid, ror_id
            FROM agents
            WHERE role = $1
            ORDER BY created_at DESC
            "#,
        )
        .bind(role)
        .fetch_all(pool)
        .await?;

        let mut agents = Vec::with_capacity(rows.len());
        for row in rows {
            let public_key_bytes: Vec<u8> = row.try_get("public_key")?;
            let public_key: [u8; 32] =
                public_key_bytes
                    .try_into()
                    .map_err(|_| DbError::InvalidData {
                        reason: "public_key is not 32 bytes".to_string(),
                    })?;

            agents.push(Agent::with_id(
                AgentId::from_uuid(row.try_get("id")?),
                public_key,
                row.try_get("display_name")?,
                row.try_get("created_at")?,
                row.try_get("labels")?,
                row.try_get("orcid")?,
                row.try_get("ror_id")?,
            ));
        }
        Ok(agents)
    }

    /// Return all agents whose `agent_capabilities` row satisfies every
    /// constraint expressed in `filter`.
    ///
    /// Fields set to `None` are ignored (any value is accepted).
    /// Fields set to `Some(true)` require the capability to be `true`.
    /// Fields set to `Some(false)` require the capability to be `false`.
    ///
    /// Agents that have no row in `agent_capabilities` are excluded when any
    /// filter field is `Some(…)`.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool, filter))]
    pub async fn find_by_capability(
        pool: &PgPool,
        filter: &CapabilityFilter,
    ) -> Result<Vec<Agent>, DbError> {
        use sqlx::Row as _;

        // Build the WHERE clause dynamically.  Positional parameters ($1…$N)
        // are appended for each Some(v) in the filter.
        let mut sql = String::from(
            r#"
            SELECT a.id, a.public_key, a.display_name, a.created_at, a.labels, a.orcid, a.ror_id
            FROM agents a
            INNER JOIN agent_capabilities ac ON ac.agent_id = a.id
            WHERE 1=1
            "#,
        );

        let mut param_idx: u32 = 1;
        let mut bool_params: Vec<bool> = Vec::new();

        macro_rules! add_filter {
            ($field:expr, $col:expr) => {
                if let Some(v) = $field {
                    sql.push_str(&format!(" AND ac.{} = ${}", $col, param_idx));
                    bool_params.push(v);
                    param_idx += 1;
                }
            };
        }

        add_filter!(filter.can_submit_claims, "can_submit_claims");
        add_filter!(filter.can_provide_evidence, "can_provide_evidence");
        add_filter!(filter.can_challenge_claims, "can_challenge_claims");
        add_filter!(filter.can_invoke_tools, "can_invoke_tools");
        add_filter!(filter.can_spawn_agents, "can_spawn_agents");
        add_filter!(filter.can_modify_policies, "can_modify_policies");
        add_filter!(filter.privileged_access, "privileged_access");

        // Suppress the "value assigned but never read" warning on the last
        // increment of param_idx.
        let _ = param_idx;

        sql.push_str(" ORDER BY a.created_at DESC");

        // Bind each bool parameter in order using the chained `.bind()` API.
        let mut query = sqlx::query(&sql);
        for v in &bool_params {
            query = query.bind(*v);
        }

        let rows = query.fetch_all(pool).await?;

        let mut agents = Vec::with_capacity(rows.len());
        for row in rows {
            let public_key_bytes: Vec<u8> = row.try_get("public_key")?;
            let public_key: [u8; 32] =
                public_key_bytes
                    .try_into()
                    .map_err(|_| DbError::InvalidData {
                        reason: "public_key is not 32 bytes".to_string(),
                    })?;

            agents.push(Agent::with_id(
                AgentId::from_uuid(row.try_get("id")?),
                public_key,
                row.try_get("display_name")?,
                row.try_get("created_at")?,
                row.try_get("labels")?,
                row.try_get("orcid")?,
                row.try_get("ror_id")?,
            ));
        }
        Ok(agents)
    }

    // =========================================================================
    // OAuth principal identity (PR-02)
    //
    // Every one of the queries below uses the RUNTIME `sqlx::query`/`query_as`
    // API rather than the `query!` macros. That is deliberate: they read and
    // write `agents.key_kind`, which only exists once migration 061 has been
    // applied, and a macro would demand a `.sqlx/` cache entry describing a
    // column that a not-yet-migrated checkout cannot produce.
    // =========================================================================

    /// Idempotently materialise the `agents` row for an OAuth client, so
    /// `AuthContext.agent_id` is never `None` on an authenticated request.
    ///
    /// This IS the "linked later" helper that
    /// `crates/epigraph-api/src/oauth/register.rs` promised in a comment, named,
    /// and never had. It is called at every token-mint site rather than at
    /// registration time, so a client registered before this shipped acquires
    /// its principal on its next token.
    ///
    /// Steps, all on the caller's connection so the caller may wrap them in one
    /// transaction:
    /// 1. `SELECT agent_id, client_id, client_type FROM oauth_clients ...
    ///    FOR UPDATE` — early return when the client is already linked (the warm
    ///    path: one indexed read). `client_type` is read from the LOCKED ROW
    ///    rather than taken as a parameter, so a caller cannot pass one
    ///    inconsistent with what is stored (`providers::provision` hardcoded
    ///    `"human"`). For a human client, `client_name` and
    ///    `legal_contact_email` are then read from the same locked row: a
    ///    provider-provisioned person is named as the provider asserted
    ///    ([`provider_asserted_person_name`], never an email), and every other
    ///    principal is named `oauth:<client row id>`. A client that is already
    ///    linked keeps its agent and name (no backfill).
    /// 2. **`client_type = 'agent'` first.** For an agent client the `client_id`
    ///    IS the hex Ed25519 public key by construction
    ///    (`oauth/register.rs` requires it; `oauth/token.rs` decodes it to
    ///    verify the client assertion). Such a client already HAS a signing
    ///    identity, and elsewhere the kernel resolves that identity by
    ///    `agents.public_key` (`routes/policies.rs`, `routes/workflows.rs`). If
    ///    a derived placeholder were minted instead, the token's `agent_id`
    ///    would name a different row than the agent's own claims are authored
    ///    under — so under PR-03/PR-07, where the JWT principal becomes the
    ///    viewer identity, an agent's own claims would be invisible to its own
    ///    token. So: if `client_id` decodes to 32 bytes and an `ed25519` agent
    ///    holds that key, link to THAT row.
    ///
    ///    **Unless that row's key is computable from public inputs**
    ///    (backlog 55fba366). The client proves only that it holds the
    ///    private half of `client_id`, and for two shapes of legacy row that
    ///    is no proof of being the agent: an LLM identity (`llm_model` in
    ///    `properties`, or `source = 'mcp-llm-agent'`: the old epigraph-mcp
    ///    create path keyed it as `BLAKE3("llm-agent:{model}:{prompt hash}")`)
    ///    and a document-ingest author node whose key is `did_key_for_author`
    ///    of its own name or ORCID. Both predate migration 230's
    ///    `seed-derived` kind, which is set at insert only, so they are still
    ///    `ed25519`. Such a row is REFUSED ([`DbError::Refused`], authority),
    ///    not skipped: a derived placeholder in its place would answer a
    ///    client that believes it speaks as that agent with a different
    ///    principal. Nothing is linked, so an operator can still decide.
    /// 3. Otherwise derive a 32-byte PLACEHOLDER public key from the client's
    ///    row id. `agents.public_key` is `bytea NOT NULL CHECK (octet_length =
    ///    32)` with a UNIQUE constraint, so a keyless principal cannot exist
    ///    without one. It is recorded as `key_kind = 'derived'`; it is **not** a
    ///    signature verifier and every signature path must filter
    ///    `key_kind = 'ed25519'` (see [`Self::public_key_if_signer`]).
    /// 4. insert the agent,
    ///    `ON CONFLICT (public_key) DO UPDATE ... WHERE agents.key_kind =
    ///    'derived' RETURNING`. `DO UPDATE` rather than `DO NOTHING` is
    ///    load-bearing: `DO NOTHING` returns no row on the lost-race path, which
    ///    would surface as intermittent 500s under concurrent first-mints. The
    ///    `WHERE agents.key_kind = 'derived'` is a SECURITY predicate: without
    ///    it, an unconditional `DO UPDATE` ADOPTS whatever row already holds
    ///    that key, `key_kind = 'ed25519'` included, and the invariant
    ///    [`Self::public_key_if_signer`] rests on — "an OAuth-principal agent is
    ///    never a signer" — silently fails. It is reachable:
    ///    `POST /api/v1/agents` accepts an arbitrary 32-byte `public_key` from
    ///    any `agents:write` holder, and `oauth_clients.id` is exposed as the
    ///    JWT `sub` and by the admin client listing, so pre-creating an agent at
    ///    `blake3::derive_key("epigraph-oauth-client", <victim client uuid>)`
    ///    with a key you hold the private half of would make you that client's
    ///    principal, with a real verifier. Zero returned rows is therefore a
    ///    hard error, not a retry.
    /// 5. link the client (write-once; see
    ///    `OAuthClientRepository::set_agent_id`).
    /// 6. ensure the principal's personal group exists.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if any statement fails,
    /// `DbError::InvalidData` if `client_row_id` names no `oauth_clients` row,
    /// `DbError::DuplicateKey` if the derived key is squatted by a row that
    /// is not a `derived` OAuth principal, `DbError::Refused` (authority) if
    /// an agent client's key belongs to an LLM identity or a name- or
    /// ORCID-derived author row (step 2), and `DbError::MembershipRevoked` if
    /// the adopted agent holds only a revoked personal-group membership (step
    /// 6 no longer restores it; the RAISE aborts the caller's transaction, so
    /// the client stays unlinked).
    #[instrument(skip(conn))]
    pub async fn ensure_for_client(
        conn: &mut sqlx::PgConnection,
        client_row_id: Uuid,
    ) -> Result<AgentId, DbError> {
        // 1. Lock the client row and check for an existing link.
        // Migration 118: the row lock is taken inside a SECURITY DEFINER
        // (`FOR UPDATE` needs the UPDATE privilege, which the application role
        // no longer holds on `oauth_clients`). A lock taken in a function is
        // held until the caller's transaction ends, exactly as before.
        let existing: Option<(Option<Uuid>, String, String)> = sqlx::query_as(
            "SELECT agent_id, client_id, client_type \
             FROM public.epigraph_oauth_client_lock_for_link($1)",
        )
        .bind(client_row_id)
        .fetch_optional(&mut *conn)
        .await?;

        let (client_id, client_type) = match existing {
            Some((Some(agent_id), _, _)) => return Ok(AgentId::from_uuid(agent_id)),
            Some((None, client_id, client_type)) => (client_id, client_type),
            None => {
                return Err(DbError::InvalidData {
                    reason: format!("oauth_clients row {client_row_id} does not exist"),
                })
            }
        };

        // `agents.agent_type` has no CHECK, but the kernel's vocabulary is
        // human | software_agent. Map the OAuth client_type onto it.
        let agent_type = match client_type.as_str() {
            "human" => "human",
            _ => "software_agent", // "agent" and "service"
        };
        // A provider-provisioned person is named as the provider asserted
        // (operator ruling, human-identity visibility spec section 9); every
        // other principal keeps the placeholder. The name is read from the
        // row locked above: this transaction holds its FOR UPDATE, so no
        // writer can change it between the two statements, and the
        // application role keeps SELECT on `oauth_clients` (118).
        let provider_name = if client_type == "human" {
            let (client_name, email): (String, Option<String>) = sqlx::query_as(
                "SELECT client_name::text, legal_contact_email::text \
                   FROM public.oauth_clients WHERE id = $1",
            )
            .bind(client_row_id)
            .fetch_one(&mut *conn)
            .await?;
            provider_asserted_person_name(&client_type, &client_id, &client_name, email.as_deref())
        } else {
            None
        };
        let display_name = provider_name.unwrap_or_else(|| format!("oauth:{client_row_id}"));

        // 2. An agent client's client_id IS its Ed25519 public key. Adopt the
        //    real signer row when one exists rather than minting a second,
        //    derived principal beside it.
        let real_signer: Option<Uuid> = if client_type == "agent" {
            match hex::decode(&client_id) {
                Ok(bytes) if bytes.len() == 32 => {
                    let row: Option<(Uuid, Option<String>, Option<String>, bool)> = sqlx::query_as(
                        "SELECT id, display_name, orcid, \
                                    COALESCE(properties ? 'llm_model' \
                                             OR properties ->> 'source' = 'mcp-llm-agent', \
                                             false) \
                               FROM agents WHERE public_key = $1 AND key_kind = 'ed25519'",
                    )
                    .bind(bytes.as_slice())
                    .fetch_optional(&mut *conn)
                    .await?;
                    match row {
                        None => None,
                        Some((id, name, orcid, llm)) => {
                            refuse_computable_key_adoption(
                                client_row_id,
                                &bytes,
                                name.as_deref(),
                                orcid.as_deref(),
                                llm,
                            )?;
                            Some(id)
                        }
                    }
                }
                _ => None,
            }
        } else {
            None
        };

        let agent_id = if let Some(id) = real_signer {
            id
        } else {
            // 3. Derive the placeholder key.
            let derived = blake3::derive_key("epigraph-oauth-client", client_row_id.as_bytes());

            // 4. Insert (or re-find) the agent — but ONLY ever a derived one.
            //
            // The upsert itself is `public.epigraph_provision_oauth_agent()`
            // (migration 077), a SECURITY DEFINER writer, for the same reason
            // `ensure_personal_group` delegates: this runs pre-authentication,
            // so the only policy arm that could admit it is one keyed on "the
            // session proved nothing" — and because the request path never
            // stamps the session GUCs, that is an app connection's steady state,
            // not a pre-authentication instant. Such an arm was live on every
            // statement and reached every `key_kind = 'derived'` row.
            //
            // The function wraps the SAME statement, `WHERE agents.key_kind =
            // 'derived'` guard included. A `RETURNS uuid` function always yields
            // exactly one row, so the zero-rows case that used to arrive as
            // `None` from `fetch_optional` now arrives as an inner `NULL` — the
            // binding is `(Option<Uuid>,)` and the refusal below is driven off
            // that inner `Option`. Reading it as "a row came back, therefore it
            // worked" would silently drop the guard.
            let (row,): (Option<Uuid>,) =
                sqlx::query_as("SELECT public.epigraph_provision_oauth_agent($1, $2, $3)")
                    .bind(derived.as_slice())
                    .bind(&display_name)
                    .bind(agent_type)
                    .fetch_one(&mut *conn)
                    .await?;

            row.ok_or_else(|| DbError::DuplicateKey {
                entity: format!(
                    "agents.public_key derived for oauth_clients {client_row_id} is held by a \
                     non-derived agent; refusing to adopt it as an OAuth principal"
                ),
                constraint: None,
            })?
        };

        // 5. Link the client (write-once).
        crate::repos::oauth_client::OAuthClientRepository::set_agent_id(
            &mut *conn,
            client_row_id,
            agent_id,
        )
        .await?;

        // 6. Personal group, so D2's derivation is total from the first token.
        Self::ensure_personal_group(&mut *conn, agent_id).await?;

        Ok(AgentId::from_uuid(agent_id))
    }

    /// Resolve the agent's personal group, provisioning it the FIRST time.
    /// Returns the group id.
    ///
    /// **The statements live in `public.epigraph_ensure_personal_group()`, not
    /// here** — created by migration 077, whose body migration 105 replaced.
    /// They are a bootstrap: the mint runs before any principal exists, so no
    /// membership-keyed policy on `groups` or `group_memberships` can admit
    /// them. Expressing that as a policy arm was tried and was wrong — the only
    /// predicate available to a policy is the row's own shape, and `did_key` is
    /// derived from `created_by_agent_id`, so such an arm references no session
    /// state and grants every connection read of every personal group and every
    /// personal-group membership row, `wrapped_key_share` included. A
    /// `SECURITY DEFINER` function confines the bootstrap to the statements
    /// that need it and leaves the policies with no personal-group arm in
    /// either direction.
    ///
    /// # The contract (migration 105)
    ///
    /// For the (personal group, agent) pair, across every epoch:
    ///
    /// * a LIVE row exists — returns the group and writes NOTHING; the row's
    ///   role is kept, so a deliberate demotion to `reader` stands;
    /// * only REVOKED rows exist — refuses with [`DbError::MembershipRevoked`]
    ///   (SQLSTATE `RVK01`). Reversing a revocation is an operator action;
    /// * no row of any state — provisions the group (if absent) and one live
    ///   epoch-0 `admin` membership.
    ///
    /// Migration 077's body instead ended in `ON CONFLICT (group_id, agent_id,
    /// epoch) DO UPDATE SET revoked_at = NULL, role = 'admin'`, so every call
    /// revived a revoked membership and promoted a demoted one. Any caller that
    /// read "no group" on an UNSTAMPED `epigraph_app` connection — where
    /// `groups_tenancy` hides the group — and then called this reached that
    /// revival: PR-09's `EpiGraphMcpFull::agent_id` (per HTTP session), the
    /// recall audit (#493), and the ingest executor's system agent (#498).
    ///
    /// The refusal is a RAISE, not a NULL return, so a raw-SQL caller cannot
    /// mistake it for success, and it aborts the caller's transaction.
    ///
    /// Idempotency comes from a deterministic `did_key`
    /// (`did:epigraph:personal:<agent_uuid>`) against the existing
    /// `groups_did_key_key UNIQUE`, so no extra column on `agents` is needed to
    /// remember it.
    ///
    /// `public_key = ''::bytea` is mandatory, not a shortcut:
    /// `groups_public_key_shape` (migration 060) requires
    /// `octet_length(public_key) = 0` for every `kind <> 'team'`. A personal
    /// group carries no key material at all, so no `group_key_epochs` row is
    /// created either — `group_memberships` has no FK to it, and the
    /// membership's `wrapped_key_share` is empty for the same reason.
    ///
    /// # Errors
    /// Returns [`DbError::MembershipRevoked`] if the agent holds only revoked
    /// rows in its personal group, and `DbError::QueryFailed` if a statement
    /// fails.
    #[instrument(skip(conn))]
    pub async fn ensure_personal_group(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
    ) -> Result<Uuid, DbError> {
        let (group_id,): (Uuid,) =
            sqlx::query_as("SELECT public.epigraph_ensure_personal_group($1)")
                .bind(agent_id)
                .fetch_one(&mut *conn)
                .await?;

        Ok(group_id)
    }

    /// "May `agent_id` act for an operator?" — its ACTING operator link, through
    /// migration 107's `epigraph_operator_actor` definer read, or `None`.
    ///
    /// An acting link is an `operator_links` row that is NOT retired AND a live
    /// `writer`/`admin` membership for the agent in the group that row names,
    /// that group being the operator's own personal group. The row is writable
    /// only inside a link function's definer frame (or on a maintenance login),
    /// which is what makes a link unforgeable from an `epigraph_app` session;
    /// the `OPERATED_BY` edge is the graph record and grants nothing, so an HTTP
    /// server's auth-lineage edges (`EpiGraphMcpFull::record_auth_lineage`)
    /// never read as links. The membership half is what lets the operator end
    /// the agent's authority with an ordinary revoke.
    ///
    /// Used for the CALLER side of `require_owner_or_admin` and by
    /// [`crate::repos::ClaimRepository::default_decl_for_author`] — never for
    /// "whose claim is this?", which is [`Self::operator_of_author`].
    ///
    /// `operator_links` is keyed on the agent, so there is at most one.
    ///
    /// # Why a definer function and not a read of the tables
    ///
    /// On an unstamped `epigraph_app` session `groups_tenancy` and
    /// `group_memberships_tenancy` hide every row, so an inline read here would
    /// answer "no operator" on exactly the connections that most need the
    /// answer, and the caller would fall through to minting. The definer read
    /// does not depend on the session's stamp.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the function is absent (a database that has not
    /// applied migration 107) or the read fails. Deliberately NOT mapped to
    /// "no operator": a binary that cannot ask must not author as if the answer
    /// were no.
    pub async fn operator_actor(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
    ) -> Result<Option<OperatorLink>, DbError> {
        let row: Option<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT operator_id, operator_group_id \
               FROM public.epigraph_operator_actor($1)",
        )
        .bind(agent_id)
        .fetch_optional(&mut *conn)
        .await?;
        Ok(row.map(|(operator_id, operator_group_id)| OperatorLink {
            operator_id,
            operator_group_id,
        }))
    }

    /// The HUMAN `agent` acts for (migration 149's `epigraph_human_of`): the
    /// agent itself when it is a registered human operator; else its operator
    /// link (only a non-retired one when `live_only`); else the human its sole
    /// client is allowlisted to (149 arm (c)). `None` when it is bound to no
    /// human, and, with `live_only`, when its only link is retired. The one
    /// read that answers "which human is this" across all three bindings.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the function is absent or the read fails.
    pub async fn human_of(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
        live_only: bool,
    ) -> Result<Option<Uuid>, DbError> {
        Ok(
            sqlx::query_scalar("SELECT public.epigraph_human_of($1, $2)")
                .bind(agent_id)
                .bind(live_only)
                .fetch_one(&mut *conn)
                .await?,
        )
    }

    /// [`Self::human_of`] for many agents in one read: each agent of `agents`
    /// that is bound to a human, mapped to that human. An agent bound to no
    /// human (or, with `live_only`, only through a retired link) is absent.
    /// Duplicates in `agents` are harmless; an empty slice issues no query.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the function is absent or the read fails.
    pub async fn humans_of<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        agents: &[Uuid],
        live_only: bool,
    ) -> Result<std::collections::HashMap<Uuid, Uuid>, DbError> {
        if agents.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let rows: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(
            "SELECT a.id, public.epigraph_human_of(a.id, $2) \
               FROM (SELECT DISTINCT unnest($1::uuid[]) AS id) a",
        )
        .bind(agents)
        .bind(live_only)
        .fetch_all(executor)
        .await?;
        Ok(rows
            .into_iter()
            .filter_map(|(agent, human)| human.map(|h| (agent, h)))
            .collect())
    }

    /// How `writer` speaks for each of `agents`, for the writes that put words
    /// in an agent's mouth (an `asserts` or authorship edge FROM the agent):
    /// [`SpeaksFor::Itself`] when the agent IS the writer,
    /// [`SpeaksFor::Operator`] when the writer is the human the agent acts for
    /// through a binding in force now (migration 149's
    /// `epigraph_human_of(agent, true)`: a retired link or a revoked
    /// allowance confers nothing). An agent the writer does not speak for is
    /// absent. The one rule the document ingest's explicit authors and
    /// `POST /api/v1/edges` share.
    ///
    /// Authority, not disclosure: it reads binding STATUS on purpose (a
    /// suspended client's agent cannot be spoken for), which is why it is not
    /// the binding-record read the agent card shows.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn speaks_for<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        writer: Uuid,
        agents: &[Uuid],
    ) -> Result<std::collections::HashMap<Uuid, SpeaksFor>, DbError> {
        let others: Vec<Uuid> = agents.iter().copied().filter(|a| *a != writer).collect();
        let humans = Self::humans_of(executor, &others, true).await?;
        Ok(agents
            .iter()
            .filter_map(|a| {
                if *a == writer {
                    Some((*a, SpeaksFor::Itself))
                } else if humans.get(a) == Some(&writer) {
                    Some((*a, SpeaksFor::Operator))
                } else {
                    None
                }
            })
            .collect())
    }

    /// May `agent_id` run now? Migration 166's `epigraph_role_agent_may_run`,
    /// EXECUTE-able on the request DSN (and by the identity attestor). An
    /// unattached agent always may; an attached one only while its linked
    /// human holds every role it is attached to.
    ///
    /// Asked on ONE connection, inside a transaction that stamps `agent_id` as
    /// `epigraph.principal_id` (transaction-local, so the stamp ends with the
    /// read): since migration 248 an application session is answered only
    /// about its own stamped principal (the attestor and a maintenance session
    /// about any agent). The caller asks about the agent it is about to serve.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the function is absent (a database that has
    /// not applied migration 166) or the read fails. Deliberately NOT mapped to
    /// "may run": a binary that cannot ask must not start as if the answer
    /// were yes.
    pub async fn role_agent_may_run(
        pool: &PgPool,
        agent_id: Uuid,
    ) -> Result<RoleAgentRunGate, DbError> {
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT set_config('epigraph.principal_id', $1, true)")
            .bind(agent_id.to_string())
            .execute(&mut *tx)
            .await?;
        let gate = sqlx::query_as::<_, RoleAgentRunGate>(
            "SELECT may_run, role, holder, reason \
               FROM public.epigraph_role_agent_may_run($1)",
        )
        .bind(agent_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(gate)
    }

    /// [`Self::operator_actor`] for a caller holding a pool.
    ///
    /// # Errors
    /// As [`Self::operator_actor`], plus `DbError::ConnectionFailed` if no
    /// connection can be acquired.
    pub async fn operator_actor_pool(
        pool: &PgPool,
        agent_id: Uuid,
    ) -> Result<Option<OperatorLink>, DbError> {
        let mut conn = pool.acquire().await?;
        Self::operator_actor(&mut conn, agent_id).await
    }

    /// [`Self::operator_actor`] for an ACT that grants authority on the
    /// answer: read on the act's own transaction, after taking 107's link
    /// advisory lock (`epigraph.operator_links`) in SHARED mode, held until
    /// that transaction ends.
    ///
    /// Every link writer and 191's retire verb (`epigraph_retire_operator_link`)
    /// take that lock EXCLUSIVELY before they touch a link. So:
    ///
    /// * a retire in flight when the act asks makes the act wait; the read
    ///   then runs after the retire commits and answers "not acting";
    /// * a retire that starts after the read waits for the act to commit, so
    ///   the act lands before the retire, never after it.
    ///
    /// Either way an act admitted on a link cannot land after that link's
    /// retire committed. Shared mode does not serialise acts against each
    /// other. Two acts holding it never wait on each other.
    ///
    /// # What the caller must guarantee
    ///
    /// * `conn` is the transaction the act COMMITS on. A lock taken on another
    ///   connection, or one dropped before the write, is released before the
    ///   write lands and guards nothing.
    /// * That transaction is READ COMMITTED (a plain `BEGIN`, as `begin_as`
    ///   sends). The lock and the read are two statements on purpose: a read
    ///   statement's snapshot is taken when the statement starts. One
    ///   statement that both waited on the lock and read would still see the
    ///   pre-retire row, and so would any read under REPEATABLE READ.
    /// * Take it before the act's first write. A retire locks the operator
    ///   group's row `FOR UPDATE` after it takes the advisory lock. An act
    ///   that already holds a key-share lock on that row (for example from an
    ///   insert into that group) and then waits on the advisory lock would
    ///   deadlock with it.
    ///
    /// The team-group roster verbs (164, 235) take the same lock exclusively
    /// before they add, remove or re-role a member, so a writer-membership
    /// revoke made through them is serialised like a retire. Such a revoke
    /// also ends the acting link (`epigraph_operator_actor` joins the live
    /// writer row). So do the repository's own revokes,
    /// `GroupMembershipRepository::remove_member` and
    /// `revoke_member_unless_last_admin(_conn)` (backlog f1438bfb), which
    /// take it exclusively before their first row lock. It does NOT
    /// serialise any other statement that UPDATEs `group_memberships`
    /// directly, nor a direct maintenance `UPDATE` of
    /// `operator_links.retired`, which 191 leaves unserialised.
    ///
    /// # Errors
    /// As [`Self::operator_actor`]; the lock statement's failure is
    /// `DbError::QueryFailed`.
    pub async fn operator_actor_for_act(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
    ) -> Result<Option<OperatorLink>, DbError> {
        sqlx::query(
            "SELECT pg_catalog.pg_advisory_xact_lock_shared(\
                 pg_catalog.hashtext('epigraph.operator_links'))",
        )
        .execute(&mut *conn)
        .await?;
        Self::operator_actor(conn, agent_id).await
    }

    /// "May a token that `delegator_agent` asked for act as `principal`?" —
    /// THE per-request liveness check of a delegated run token (a token whose
    /// `dlg` claim names `delegator_agent`), run once per request by the REST
    /// bearer middlewares and the MCP dispatch, whose answer the viewers and
    /// the ownership gate reuse. `Some` iff ALL of these hold at the moment of
    /// the read:
    ///
    /// * `run_tokens` is [`RunTokens::On`] (else `None` with no read at all);
    /// * `delegator_agent` is bound to a human through migration 149's
    ///   allowlist ([`CLIENT_ALLOWLIST_BINDING`]): its allowance is not
    ///   revoked, its client is `active` and `service`/`agent`, it holds no
    ///   operator link and operates no agent, and its operator is a registered
    ///   human (149's arm (c), `epigraph_author_binding`);
    /// * that human (`epigraph_human_of(delegator, true)`) is the operator of
    ///   `principal`'s ACTING link ([`Self::operator_actor`]: a not-retired
    ///   record and a live writer membership of the operator's group);
    /// * `delegator_agent` ITSELF holds a live `writer`/`admin` membership of
    ///   that operator's group (`epigraph_live_memberships`, the read the
    ///   viewer resolves on). A PRECONDITION of admission, not a bound on
    ///   what the token may do: the admitted viewer is the principal's own
    ///   membership set, as on stdio, and its writes are bounded by the
    ///   database's operator-scope rule (migration 122, `OPL02`) to groups
    ///   the operator writes.
    ///
    /// An unlinked `principal` is never delegated to: it has no acting link.
    ///
    /// ONE statement on one connection, every read through an app-executable
    /// `SECURITY DEFINER` function, so it answers the same on an unstamped
    /// `epigraph_app` session as on a privileged one, and from one snapshot.
    /// No cache: a revoke, a retire or a suspension takes effect on the next
    /// request.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if a function is absent or the read fails.
    /// Never mapped to "not live" by this function; every caller refuses on an
    /// error (fails closed).
    pub async fn delegated_principal_pool(
        pool: &PgPool,
        run_tokens: RunTokens,
        delegator_agent: Uuid,
        principal: Uuid,
    ) -> Result<Option<DelegationLive>, DbError> {
        if run_tokens != RunTokens::On {
            return Ok(None);
        }
        // Migration 236: the live-membership read answers only for the session
        // principal, and this asks about the DELEGATOR's own memberships, so
        // the statement stamps the delegator as its principal for itself
        // (transaction-local; the statement is its own transaction on a pool
        // connection). The read's argument is the stamped value, so the stamp
        // precedes the call. Nothing else here reads the principal.
        let row: Option<(Uuid, Uuid)> = sqlx::query_as(DELEGATED_PRINCIPAL_SQL)
            .bind(delegator_agent)
            .bind(principal)
            .bind(CLIENT_ALLOWLIST_BINDING)
            .fetch_optional(pool)
            .await?;
        Ok(row.map(|(operator_id, operator_group_id)| DelegationLive {
            operator_id,
            operator_group_id,
        }))
    }

    /// [`Self::delegated_principal_pool`] on a connection the caller already
    /// holds, inside its transaction: the same one statement, so the same
    /// answer, without a second connection from the pool (backlog bdc96181:
    /// a write that asks it while holding its own transaction's connection
    /// must not wait on the pool for another).
    ///
    /// The statement stamps the DELEGATOR as `epigraph.principal_id`,
    /// transaction-locally (migration 236; see the pool variant). On a pool
    /// connection that stamp ended with the statement's own implicit
    /// transaction; here it would outlive the statement and leave every later
    /// statement of the caller's transaction (its writes included) stamped as
    /// the delegator. So the statement runs inside a SAVEPOINT that is then
    /// ROLLED BACK, which undoes the stamp (a GUC set inside a savepoint is
    /// reverted with it): the caller's stamp after the call is the stamp
    /// before it, whether the read answered or failed. The rows it read are
    /// already in hand. It takes no lock and writes nothing, so the rollback
    /// discards nothing else.
    ///
    /// `conn` must be inside a transaction (a `SAVEPOINT` outside one is an
    /// error, returned as such).
    ///
    /// # Errors
    /// As [`Self::delegated_principal_pool`]; also `DbError::QueryFailed` if
    /// the savepoint cannot be opened or rolled back.
    pub async fn delegated_principal_conn(
        conn: &mut sqlx::PgConnection,
        run_tokens: RunTokens,
        delegator_agent: Uuid,
        principal: Uuid,
    ) -> Result<Option<DelegationLive>, DbError> {
        if run_tokens != RunTokens::On {
            return Ok(None);
        }
        sqlx::query("SAVEPOINT epigraph_delegated_principal")
            .execute(&mut *conn)
            .await?;
        let row: Result<Option<(Uuid, Uuid)>, sqlx::Error> =
            sqlx::query_as(DELEGATED_PRINCIPAL_SQL)
                .bind(delegator_agent)
                .bind(principal)
                .bind(CLIENT_ALLOWLIST_BINDING)
                .fetch_optional(&mut *conn)
                .await;
        // Undo the delegator stamp (and, after a failure, the aborted state),
        // then drop the savepoint itself.
        sqlx::query("ROLLBACK TO SAVEPOINT epigraph_delegated_principal")
            .execute(&mut *conn)
            .await?;
        sqlx::query("RELEASE SAVEPOINT epigraph_delegated_principal")
            .execute(&mut *conn)
            .await?;
        Ok(row?.map(|(operator_id, operator_group_id)| DelegationLive {
            operator_id,
            operator_group_id,
        }))
    }

    /// The agent whose identity public key is `public_key`, with its ATTESTED
    /// LLM model, for the run-token grant: the principal a delegator names.
    /// `None` when no agent has the key; this never creates one. The model is
    /// `None` when the agent has no attested registration.
    ///
    /// The model is the one migration 161's registration recorded in
    /// `agent_prompt_snapshots`, a table only the attestor's definer (or a
    /// maintenance session) writes, never the application role
    /// (and whose rows never change model: the registration refuses an
    /// identity re-registered under another one). It is read through
    /// migration 199's `epigraph_agent_prompt_snapshot_at`, the one definer
    /// the application role may call on that table, at `infinity` (the
    /// latest recorded start). It is NEVER `properties ->> 'llm_model'`: that
    /// is display state the application role may rewrite on the agent's own
    /// row (077's `agents_self_update`, 118's column grant), so an identity
    /// outside the served fleet could list itself.
    ///
    /// `p_open = true` skips 199's prompt-history gate: the run-token grant is
    /// pre-authentication (no principal is stamped), and the model never
    /// leaves the server (the grant's refusal does not name it), so no caller
    /// of the request server learns more than the gated audience would.
    ///
    /// The grant uses the model only to narrow which identities it serves,
    /// never as authority, which is [`Self::delegated_principal_pool`]'s.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails (including a database without
    /// migration 199, or a role that may not EXECUTE it).
    pub async fn run_token_principal_pool(
        pool: &PgPool,
        public_key: &[u8; 32],
    ) -> Result<Option<(Uuid, Option<String>)>, DbError> {
        Ok(sqlx::query_as(
            "SELECT a.id, \
                    (SELECT s.model \
                       FROM public.epigraph_agent_prompt_snapshot_at( \
                                a.id, 'infinity'::timestamptz, true) s) \
               FROM public.agents a \
              WHERE a.public_key = $1",
        )
        .bind(public_key.as_slice())
        .fetch_optional(pool)
        .await?)
    }

    /// Refuse, with [`DbError::OperatorLinkRequired`] (`OPL01`), an author that
    /// is not bound to a human operator while the database is ARMED (migration
    /// 122); return quietly otherwise (bound, unarmed, or this session's valve
    /// off).
    ///
    /// The same definer the `claims_require_tenancy_then_operator_binding` trigger calls, so
    /// the early check and the guarantee cannot disagree. It reads nothing on
    /// the caller's connection, so it answers the same on an unstamped
    /// `epigraph_app` session as on a maintenance one.
    ///
    /// For an allowlisted author (migration 149) this passes, and the early
    /// [`Self::require_operator_scope`] is quiet too, because the membership
    /// door reads links only. Its as-itself write lands in its own personal
    /// group, and the claims trigger's writer scope is the refusal (`OPL02`).
    ///
    /// # Errors
    /// [`DbError::OperatorLinkRequired`] for an unbound author once armed;
    /// `DbError::QueryFailed` if the function is absent (a database that has
    /// not applied migration 122) or the call fails. Deliberately never mapped
    /// to "bound": a binary that cannot ask must not write as if the answer were
    /// yes.
    pub async fn require_bound_author(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
    ) -> Result<(), DbError> {
        sqlx::query("SELECT public.epigraph_require_bound_author($1)")
            .bind(agent_id)
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    /// Refuse, with [`DbError::OperatorScopeRefused`] (`OPL02`), a live-linked
    /// agent named on a row owned by `group_id` when its operator holds no
    /// writer/admin membership there (migration 122 section 1b, the MEMBERSHIP
    /// door's form); quiet for a human, an unarmed database, a privileged
    /// session and an instance-admin principal, and NOT for the valve (which
    /// relieves `OPL01` only). The claims trigger applies the stricter
    /// `epigraph_require_writer_scope`, which scopes a human too.
    ///
    /// # Errors
    /// [`DbError::OperatorScopeRefused`], or `DbError::QueryFailed` if the
    /// function is absent or the call fails.
    pub async fn require_operator_scope(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
        group_id: Uuid,
    ) -> Result<(), DbError> {
        sqlx::query("SELECT public.epigraph_require_operator_scope($1, $2)")
            .bind(agent_id)
            .bind(group_id)
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    /// Refuse a WRITER that is not entitled to write a claim owned by
    /// `group_id` (migration 122 section 2, the checks the claims trigger
    /// applies to a session principal that is not the author): `OPL01`
    /// ([`DbError::OperatorLinkRequired`]) when `writer` is unbound or `None`
    /// once the database is armed (the valve relieves this half), and `OPL02`
    /// ([`DbError::OperatorScopeRefused`]) when the writer's human holds no
    /// writer/admin membership in `group_id` (armed, whatever the valve; an
    /// instance-admin principal and a privileged session are exempt).
    ///
    /// And the ATTRIBUTION check the trigger applies to such a writer
    /// (`epigraph_require_attributable`): the rows name `author`, so `writer`
    /// must belong to `author`'s human. That half is `OPL02` keyed on the
    /// arming, so it holds with the valve open too, when the first check is
    /// relieved and the second is quiet for a writer that belongs to no human.
    ///
    /// For the write paths whose rows are authored and stamped as a SHARED
    /// system identity (workflow ingest): the database sees only that
    /// identity, so the request path binds its real caller here, on the same
    /// stamped transaction, before any row is written.
    ///
    /// # Errors
    /// [`DbError::OperatorLinkRequired`], [`DbError::OperatorScopeRefused`], or
    /// `DbError::QueryFailed` if the functions are absent or the call fails.
    pub async fn require_writer_authority(
        conn: &mut sqlx::PgConnection,
        author: Uuid,
        writer: Option<Uuid>,
        group_id: Uuid,
    ) -> Result<(), DbError> {
        sqlx::query(
            "SELECT public.epigraph_require_bound_writer($1), \
                    public.epigraph_require_writer_scope($1, $2), \
                    public.epigraph_require_attributable($3, $1, false)",
        )
        .bind(writer)
        .bind(group_id)
        .bind(author)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// Refuse a session whose principal's declared agent scopes in `group_id`
    /// do not admit every kind of row `POST /api/v1/submit/packet` writes
    /// there: the claim, its evidence and their edges, and for a packet with
    /// `labels` the labels it sets on the new claim. This asks migration
    /// 370's row doors' question of the roles those doors ask it of, before
    /// anything is written.
    ///
    /// # Errors
    /// The doors' own refusal ([`DbError::is_agent_scope_refusal`]), or
    /// `DbError::QueryFailed` if the call fails.
    pub async fn require_submit_scopes(
        conn: &mut sqlx::PgConnection,
        group_id: Uuid,
        labels: bool,
    ) -> Result<(), DbError> {
        sqlx::query(
            "SELECT public.epigraph_require_session_agent_scope($1, c.class) \
               FROM unnest(ARRAY['claim_write', 'evidence_write', 'edge_write', \
                                 'label_write']) c(class) \
              WHERE (c.class <> 'label_write' OR $2) \
                AND pg_catalog.pg_has_role(current_user, 'epigraph_app', 'USAGE') \
                AND NOT (SELECT r.rolsuper FROM pg_catalog.pg_roles r \
                          WHERE r.rolname = current_user)",
        )
        .bind(group_id)
        .bind(labels)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// How `agent_id` is bound to a human operator (migration 122, widened by
    /// migration 149): `Some("human_operator")` ([`HUMAN_OPERATOR_BINDING`]),
    /// `Some("live_link")` ([`LIVE_LINK_BINDING`]), `Some("client_allowlist")`
    /// ([`CLIENT_ALLOWLIST_BINDING`], the agent of an allowlisted OAuth
    /// client), or `None` (unbound). Independent of arming and of the valve.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the function is absent or the read fails.
    pub async fn author_binding(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
    ) -> Result<Option<String>, DbError> {
        Ok(
            sqlx::query_scalar("SELECT public.epigraph_author_binding($1)")
                .bind(agent_id)
                .fetch_one(&mut *conn)
                .await?,
        )
    }

    /// [`Self::author_binding`] for a caller holding a pool (a read through
    /// the same SECURITY DEFINER function).
    ///
    /// # Errors
    /// As [`Self::author_binding`], plus `DbError::ConnectionFailed` if no
    /// connection can be acquired.
    pub async fn author_binding_pool(
        pool: &PgPool,
        agent_id: Uuid,
    ) -> Result<Option<String>, DbError> {
        let mut conn = pool.acquire().await?;
        Self::author_binding(&mut conn, agent_id).await
    }

    /// Whether operator binding is enforced on THIS connection: the database
    /// is armed and the session's valve is not off (migration 122).
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the function is absent or the read fails.
    pub async fn operator_binding_enforced(conn: &mut sqlx::PgConnection) -> Result<bool, DbError> {
        Ok(
            sqlx::query_scalar("SELECT public.epigraph_operator_binding_enforced()")
                .fetch_one(&mut *conn)
                .await?,
        )
    }

    /// Whether the database is ARMED for operator binding (migration 122),
    /// whatever this connection's valve says. `None` when the database has not
    /// applied 122 (the arming table is absent), so a boot log can say so
    /// instead of failing.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn operator_binding_armed(pool: &PgPool) -> Result<Option<bool>, DbError> {
        let present: bool =
            sqlx::query_scalar("SELECT to_regclass('public.operator_binding_arming') IS NOT NULL")
                .fetch_one(pool)
                .await?;
        if !present {
            return Ok(None);
        }
        Ok(Some(
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM public.operator_binding_arming)")
                .fetch_one(pool)
                .await?,
        ))
    }

    /// "Whose are `agent_id`'s claims?" — the operator named by its link
    /// record, through migration 107's `epigraph_operator_of_author`, or `None`.
    ///
    /// From the `operator_links` row ALONE: RETIRED links are included, and no
    /// membership is consulted, so an operator keeps ownership of what an agent
    /// wrote after revoking or retiring it. This answers ONLY the target side
    /// of `require_owner_or_admin` and refusal-only checks (an HTTP listener
    /// must not serve as a linked signer). It must never decide authoring or
    /// the caller side: a retired identity's key may be exposed, and it holds
    /// no membership, so authoring into its operator's group would be refused
    /// by RLS and acting for the operator would be an escalation.
    ///
    /// # Errors
    /// As [`Self::operator_actor`].
    pub async fn operator_of_author(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
    ) -> Result<Option<AuthorOperator>, DbError> {
        Ok(sqlx::query_as::<_, AuthorOperator>(
            "SELECT operator_id, operator_group_id, retired \
               FROM public.epigraph_operator_of_author($1)",
        )
        .bind(agent_id)
        .fetch_optional(&mut *conn)
        .await?)
    }

    /// [`Self::operator_of_author`] for a caller holding a pool.
    ///
    /// # Errors
    /// As [`Self::operator_of_author`], plus `DbError::ConnectionFailed` if no
    /// connection can be acquired.
    pub async fn operator_of_author_pool(
        pool: &PgPool,
        agent_id: Uuid,
    ) -> Result<Option<AuthorOperator>, DbError> {
        let mut conn = pool.acquire().await?;
        Self::operator_of_author(&mut conn, agent_id).await
    }

    /// "Does any agent name `agent_id` as its operator?", through migration
    /// 107's `epigraph_operates_agents` (retired links included).
    ///
    /// REFUSAL-ONLY (107 section 9): an HTTP listener must not serve as a
    /// signer that is anyone's operator, because on an unauthenticated HTTP
    /// transport every anonymous caller IS the signer, and would then satisfy
    /// "caller is the operator of the claim's author". Never use it to GRANT.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails (e.g. a database without 107).
    pub async fn operates_agents(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
    ) -> Result<bool, DbError> {
        Ok(
            sqlx::query_scalar::<_, bool>("SELECT public.epigraph_operates_agents($1)")
                .bind(agent_id)
                .fetch_one(&mut *conn)
                .await?,
        )
    }

    /// [`Self::operates_agents`] for a caller holding a pool.
    ///
    /// # Errors
    /// As [`Self::operates_agents`], plus `DbError::ConnectionFailed` if no
    /// connection can be acquired.
    pub async fn operates_agents_pool(pool: &PgPool, agent_id: Uuid) -> Result<bool, DbError> {
        let mut conn = pool.acquire().await?;
        Self::operates_agents(&mut conn, agent_id).await
    }

    /// Record that `agent_id` is operated by `operator_id`, through migration
    /// 107's `epigraph_link_operator`.
    ///
    /// **The caller's connection privilege is the authorization.** The function
    /// is EXECUTE-able by `epigraph_maintenance` (and superusers) only; on an
    /// `epigraph_app` connection this returns the database's `42501 permission
    /// denied` as `DbError::QueryFailed`. It is never skipped or retried on a
    /// different connection — a declared link the process cannot record must be
    /// visible, not absent.
    ///
    /// Recorded once: an existing membership row of any state for the pair is
    /// left untouched, so a link an operator revoked stays revoked
    /// ([`OperatorLinkOutcome::membership_live`] and
    /// [`OperatorLinkOutcome::link_live`] report `false`). See the migration's
    /// section 3.
    ///
    /// The OPERATOR's personal group is resolved through migration 105's
    /// `epigraph_ensure_personal_group` (107 section 3), so its two refusals
    /// surface here as themselves.
    ///
    /// # Errors
    /// [`DbError::MembershipRevoked`] (RVK01) when the operator's own membership
    /// of its personal group is only revoked; [`DbError::PersonalGroupNotOwned`]
    /// (RVK02) when the group under the operator's personal did_key is not the
    /// operator's own. Both write nothing. `DbError::QueryFailed` for a
    /// permission refusal, a missing agent, a self-link, an operator that is
    /// itself operated, or an agent already linked to a DIFFERENT live
    /// operator; the database message names which.
    pub async fn link_operator(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
        operator_id: Uuid,
    ) -> Result<OperatorLinkOutcome, DbError> {
        Ok(sqlx::query_as::<_, OperatorLinkOutcome>(
            "SELECT operator_group_id, group_created, membership_created, membership_live, \
                    edge_created, link_live, link_retired \
               FROM public.epigraph_link_operator($1, $2)",
        )
        .bind(agent_id)
        .bind(operator_id)
        .fetch_one(&mut *conn)
        .await?)
    }

    /// Record that the RETIRED agent `agent_id`'s claims belong to
    /// `operator_id`, through migration 107's `epigraph_link_retired_agent`.
    ///
    /// Writes the `operator_links` row with `retired = true` and the
    /// `OPERATED_BY` edge, and creates NO membership: a retired identity's key
    /// may be publicly recomputable or exposed, so linking it must confer zero
    /// write authority. The operator (and the operator's live actors) then own
    /// its claims through `require_owner_or_admin`'s author resolution; the
    /// retired agent itself can never act for the operator.
    ///
    /// Same authorization as [`Self::link_operator`]: EXECUTE-able by
    /// `epigraph_maintenance` (and superusers) only. Idempotent on an existing
    /// RETIRED row, and never changes an existing row or membership.
    ///
    /// # Errors
    /// [`DbError::MembershipRevoked`] (RVK01) / [`DbError::PersonalGroupNotOwned`]
    /// (RVK02) from the operator's own personal group, exactly as
    /// [`Self::link_operator`]; both write nothing. `DbError::QueryFailed` for a
    /// permission refusal, a missing agent, a self-link, an operator that is
    /// itself operated, an agent that already operates others or is linked to
    /// a DIFFERENT operator, an agent with an ACTOR (not retired) link to this
    /// operator (a retire is not a demotion), or an agent holding a live
    /// `writer`/`admin` membership in the operator's group (revoke it first);
    /// the database message names which, and nothing is written.
    pub async fn link_retired_agent(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
        operator_id: Uuid,
    ) -> Result<RetiredLinkOutcome, DbError> {
        Ok(sqlx::query_as::<_, RetiredLinkOutcome>(
            "SELECT operator_group_id, group_created, link_created, link_retired, \
                    edge_created, membership_live \
               FROM public.epigraph_link_retired_agent($1, $2)",
        )
        .bind(agent_id)
        .bind(operator_id)
        .fetch_one(&mut *conn)
        .await?)
    }

    /// [`Self::link_retired_agent`] for a FORMER shared HTTP signer, through
    /// migration 116's `epigraph_link_retired_shared_signer` (batch HTTP-id).
    ///
    /// 107's retire refuses an agent whose OPERATED_BY auth-lineage names more
    /// than one principal (the shared-signer fingerprint, 107 section 9). This
    /// variant admits it only when every such principal other than the agent
    /// itself and `operator_id` is in `attested`: the maintenance caller's
    /// statement that every write the signer made for those principals belongs
    /// to the operator. The lineage check is a sanity check, not proof (edges
    /// exist only since lineage recording shipped, and are forgeable in the
    /// direction that refuses more); the attestation is the authority, and is
    /// always recorded in `security_events` (`operator.shared_signer_retired`).
    /// It is also recorded on the (agent, operator) OPERATED_BY edge, but only
    /// when this call creates that edge (`edge_created`); a pre-existing lineage
    /// edge is left untouched. Every other refusal is 107's retire, unchanged,
    /// and the link is retired with no membership.
    ///
    /// Same authorization: EXECUTE-able by `epigraph_maintenance` only.
    ///
    /// # Errors
    /// As [`Self::link_retired_agent`], plus `DbError::QueryFailed` (55000)
    /// naming each unattested lineage principal; nothing is written. (A NULL
    /// element, 22004, cannot be sent through this `&[Uuid]` binding.)
    pub async fn link_retired_shared_signer(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
        operator_id: Uuid,
        attested: &[Uuid],
    ) -> Result<RetiredLinkOutcome, DbError> {
        Ok(sqlx::query_as::<_, RetiredLinkOutcome>(
            "SELECT operator_group_id, group_created, link_created, link_retired, \
                    edge_created, membership_live \
               FROM public.epigraph_link_retired_shared_signer($1, $2, $3)",
        )
        .bind(agent_id)
        .bind(operator_id)
        .bind(attested)
        .fetch_one(&mut *conn)
        .await?)
    }

    /// Tier-B projection of one agent, filtered by what the reading session
    /// may see.
    ///
    /// `agents` is deliberately **not** a tenancy-partitioned table: authorship
    /// must render on a public claim, so the row itself stays readable and
    /// migration 077's policy on it is `USING (true)` with an explicit
    /// `-- VISIBILITY-EXEMPT:` marker. What is *not* universally readable is the
    /// PII the row carries — `agents.properties` holds `full_name`, `orcid`,
    /// `affiliations` and `email` (migration 001) — and, for a human principal,
    /// the name itself.
    ///
    /// PostgreSQL has no column-level RLS, so the narrowing is a **repo-layer
    /// projection**, decided by migration 309's `epigraph_agent_disclosure` on
    /// the session `executor` is stamped as (`read_as` from the caller's
    /// viewer): `id`, `public_key` and `key_kind` are always returned;
    /// `display_name` only when `named`; [`AgentPublicProfile::properties`],
    /// `orcid`, `ror_id` and `profile_visibility` only when `details` (the
    /// profile is public, the session IS the agent, shares a live group with
    /// it, or is privileged; for a human, also only when named). An unstamped
    /// application session reads as the anonymous outsider.
    ///
    /// "Shares a live group" counts only a membership row that still COUNTS
    /// (migration 343, backlog f712db53): an unrevoked row that has LAPSED by
    /// the 164 or 235 rule does not, exactly as migration 273's
    /// `epigraph_group_live_roster` counts; a member DERIVED from a role
    /// binding (165) holds no row and so shares no details (it may still be
    /// NAMED by the team arm). Pinned by
    /// `live_membership_readers.rs::a_profile_shows_details_to_a_live_explicit_groupmate_only`.
    ///
    /// An UNNAMED human reads exactly as a nameless OAuth service principal
    /// (operator ruling C7): such a principal's profile is `'public'` (311's
    /// mint) with the column default `{}` for properties and no ORCID / ROR,
    /// so the unnamed human is shown under its `oauth:<client row id>`
    /// placeholder (migration 322) with `profile_visibility = 'public'`,
    /// `properties = {}` and null ORCID / ROR, whatever its row holds. Its
    /// `key_kind` is its own: a provider-provisioned person is `derived`, as
    /// the service principal is (a registered operator holding a real key is
    /// the residual the spec records).
    ///
    /// The decision is made in SQL, in the same round trip as the row, so there
    /// is no window in which the caller holds the PII and has not yet decided
    /// whether it may show it.
    ///
    /// Runtime `sqlx::query_as`, like every other query in this file, so no
    /// `.sqlx/` cache entry is needed. `schema_contract.rs` is what pins the
    /// columns it names.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    #[instrument(skip(executor))]
    pub async fn get_public_profile<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        id: Uuid,
    ) -> Result<Option<AgentPublicProfile>, DbError> {
        type Row = (
            Uuid,
            Option<String>,
            Vec<u8>,
            String,
            Option<String>,
            Option<JsonValue>,
            Option<String>,
            Option<String>,
        );

        let row: Option<Row> = sqlx::query_as(
            r#"
            SELECT a.id,
                   CASE WHEN d.named THEN a.display_name
                        ELSE public.epigraph_unnamed_agent_name(a.id) END,
                   a.public_key,
                   a.key_kind,
                   CASE WHEN NOT d.named THEN 'public'
                        WHEN d.details THEN a.profile_visibility END,
                   CASE WHEN NOT d.named THEN '{}'::jsonb
                        WHEN d.details THEN a.properties END,
                   CASE WHEN d.details THEN a.orcid END,
                   CASE WHEN d.details THEN a.ror_id END
            FROM agents a
            CROSS JOIN LATERAL public.epigraph_agent_disclosure(a.id) d
            WHERE a.id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(executor)
        .await?;

        Ok(row.map(
            |(
                id,
                display_name,
                public_key,
                key_kind,
                profile_visibility,
                properties,
                orcid,
                ror_id,
            )| AgentPublicProfile {
                id,
                display_name,
                public_key,
                key_kind,
                profile_visibility,
                properties,
                orcid,
                ror_id,
            },
        ))
    }

    /// Set the SESSION PRINCIPAL's own `profile_visibility` through migration
    /// 310's definer `epigraph_set_profile_visibility`, on `conn` (which must
    /// be stamped from the caller's viewer). Only a human principal may; the
    /// target is always the principal, never an argument. One
    /// `agent.profile_visibility_set` audit row per successful call.
    ///
    /// # Errors
    /// `DbError::Refused`: `Authority` with no principal (PVS01) or for a
    /// principal that is not a person (PVS05: an operated agent, a service);
    /// `Input` for a value the CHECK does not admit (PVS02, unreachable from
    /// [`ProfileVisibility`]); `State` if the row did not move (PVS04).
    /// Nothing is changed on any of them. `DbError::QueryFailed` otherwise.
    pub async fn set_profile_visibility_conn(
        conn: &mut sqlx::PgConnection,
        visibility: ProfileVisibility,
    ) -> Result<ProfileVisibilitySet, DbError> {
        let (previous, profile_visibility, named_to_everyone): (Option<String>, String, bool) =
            sqlx::query_as(
                "SELECT previous, profile_visibility, named_to_everyone \
                   FROM public.epigraph_set_profile_visibility($1)",
            )
            .bind(visibility.as_str())
            .fetch_one(&mut *conn)
            .await
            .map_err(map_profile_visibility_error)?;
        Ok(ProfileVisibilitySet {
            previous: previous.unwrap_or_default(),
            profile_visibility,
            named_to_everyone,
        })
    }

    /// The agent's public key, but **only** when it is a real Ed25519 verifier.
    ///
    /// Returns `None` both for an unknown agent and for one whose `public_key`
    /// is the `key_kind = 'derived'` placeholder written by
    /// [`Self::ensure_for_client`], or a `key_kind =`
    /// [`KEY_KIND_SEED_DERIVED`] key whose private half anyone can compute
    /// from a public seed (migration 230). A derived key is a BLAKE3 output — nobody
    /// knows a private key for it, so feeding it to an Ed25519 verifier would
    /// merely fail; but it is indistinguishable from a real key to any reader
    /// that does not filter, so signature paths call THIS, never a bare
    /// `SELECT public_key FROM agents`.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    #[instrument(skip(conn))]
    pub async fn public_key_if_signer(
        conn: &mut sqlx::PgConnection,
        id: Uuid,
    ) -> Result<Option<Vec<u8>>, DbError> {
        let row: Option<(Vec<u8>,)> =
            sqlx::query_as("SELECT public_key FROM agents WHERE id = $1 AND key_kind = 'ed25519'")
                .bind(id)
                .fetch_optional(&mut *conn)
                .await?;
        Ok(row.map(|r| r.0))
    }

    /// The `key_kind` of the agent whose `public_key` is `public_key`, or
    /// `None` when no agent holds those bytes (`agents_public_key_unique`
    /// makes the holder unique).
    ///
    /// For a verifier that holds KEY BYTES rather than an agent id (the
    /// signer key `verify_claim` resolves through `claims.signer_id`, the
    /// `client_id` of an agent OAuth client): only `Some("ed25519")` is a
    /// signature verifier. `derived` and [`KEY_KIND_SEED_DERIVED`] are not,
    /// exactly as [`Self::public_key_if_signer`] decides for an id.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    #[instrument(skip(executor, public_key))]
    pub async fn key_kind_of_public_key<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        public_key: &[u8],
    ) -> Result<Option<String>, DbError> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT key_kind::text FROM agents WHERE public_key = $1")
                .bind(public_key)
                .fetch_optional(executor)
                .await?;
        Ok(row.map(|r| r.0))
    }
}

/// One row of migration 371's `agent_identity_links` as the verbs return it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct AgentIdentityLink {
    /// The link's id (the unlink handle).
    pub link_id: Uuid,
    /// The document ingest's person author record.
    pub ingest_agent_id: Uuid,
    /// The registered human it belongs to.
    pub human_agent_id: Uuid,
}

/// A LIVE identity link, as migration 371's reader returns it to a session
/// that may see its human named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveAgentIdentityLink {
    /// The link's id.
    pub link_id: Uuid,
    /// The document ingest's person author record.
    pub ingest_agent_id: Uuid,
    /// The registered human it belongs to.
    pub human_agent_id: Uuid,
    /// When the link was made.
    pub created_at: DateTime<Utc>,
}

/// Migration 371's admin-only, audited, reversible side link from a document
/// ingest's PERSON author record to the registered human it belongs to
/// (backlog 44146638, split 1/3 of a53ac5ca).
///
/// Display only: the agent card and `find_agent` read live links
/// ([`Self::live_links_conn`]); nothing else does, so a link grants no
/// write authority (no supersede, countersign, retract or evidence right over
/// the record's claims, papers or edges), and neither verb writes an edge, a
/// claim or a signature. Each verb runs on the CALLER's stamped transaction;
/// the definer decides who may (a live instance admin) and records one
/// `platform.custodial_act` audit row.
///
/// Reached as `epigraph_db::repos::agent::AgentIdentityLinkRepository`.
pub struct AgentIdentityLinkRepository;

/// Map migration 371's refusals (`AIL01`..`AIL09`) to designed refusals of the
/// kind the refusal-code registry gives them.
fn map_identity_link_error(e: sqlx::Error) -> DbError {
    DbError::from_definer(e, crate::refusal_codes::Family::Ail)
}

impl AgentIdentityLinkRepository {
    /// Link `ingest` (a document ingest's person author record) to `human` (a
    /// registered human), through migration 371's
    /// `epigraph_link_agent_identity`, on `conn` (a transaction stamped from
    /// the caller's viewer; the caller commits).
    ///
    /// The definer cannot compute BLAKE3 (migration 230's header), so the key
    /// arms of its `AIL03` are decided here, with the same code, after the
    /// definer accepted the call and before it is kept: the record's key must
    /// be the ingest's name- or ORCID-derived author key (`did_key_for_author`
    /// of its stored name or ORCID), and never a system role's legacy
    /// public-constant key (which 230 classes seed-derived too). The shapes
    /// SQL can see (an `org:` organization node, a `derived` key such as the
    /// unkeyed LLM identity, an LLM profile) are the definer's own `AIL03`
    /// arms. A refusal here rolls the definer's row and audit back (a
    /// savepoint), so `conn` must be in a transaction.
    ///
    /// `viewer` is the caller's, the one `conn` is stamped from. It cannot
    /// widen the answer: only a PUBLIC author record of the ingest vouches for
    /// a key that is not derived.
    ///
    /// # Errors
    /// `DbError::Refused`: `Authority` for a caller that is not a live instance
    /// admin (AIL01); `Input` for a missing argument or blank reason (AIL02), an
    /// ingest side that is not a person author record created by document
    /// ingest (AIL03), a human side that is not a registered human (AIL04), or
    /// an ingest side that is a human principal (AIL05: two humans); `State`
    /// when the record already has a live link (AIL06). Nothing is changed on
    /// any of them. `DbError::QueryFailed` otherwise.
    pub async fn link_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        ingest: Uuid,
        human: Uuid,
        reason: &str,
    ) -> Result<AgentIdentityLink, DbError> {
        // The definer decides first (the admin gate, then every SQL-decidable
        // refusal), under a savepoint, so a non-admin learns nothing and two
        // humans answer the definer's AIL05; the key arms then decide on the
        // row the definer accepted, and a refusal there rolls the link and its
        // audit row back to the savepoint. A savepoint also refuses an
        // autocommit connection (25P01), where nothing could be rolled back.
        //
        // VISIBILITY-EXEMPT: WRITE path. The statements here are the savepoint
        // and the definer, which decides on the caller's stamped transaction
        // and returns the link it wrote; the one tenanted read, the author
        // record, spends the viewer in `publicly_recorded_conn`.
        sqlx::query("SAVEPOINT epigraph_identity_link")
            .execute(&mut *conn)
            .await?;
        let linked: Result<(Uuid, Uuid, Uuid), DbError> = sqlx::query_as(
            "SELECT link_id, ingest_agent_id, human_agent_id \
               FROM public.epigraph_link_agent_identity($1, $2, $3)",
        )
        .bind(ingest)
        .bind(human)
        .bind(reason)
        .fetch_one(&mut *conn)
        .await
        .map_err(map_identity_link_error);
        let refused = match &linked {
            Err(_) => None,
            Ok(_) => {
                // A node matched on ORCID (or whose name needs more than its
                // key) has a random key: the ingest's own PUBLIC record says
                // what it is. One only the caller's groups read does not
                // count, so every caller is answered alike.
                let recorded = crate::repos::IngestAuthorRepository::publicly_recorded_conn(
                    &mut *conn, viewer, ingest,
                )
                .await?;
                Self::author_key_refusal(&mut *conn, ingest, recorded).await?
            }
        };
        if linked.is_err() || refused.is_some() {
            sqlx::query("ROLLBACK TO SAVEPOINT epigraph_identity_link")
                .execute(&mut *conn)
                .await?;
        }
        sqlx::query("RELEASE SAVEPOINT epigraph_identity_link")
            .execute(&mut *conn)
            .await?;
        if let Some(message) = refused {
            return Err(DbError::Refused {
                kind: crate::errors::RefusalKind::Input,
                message,
            });
        }
        let (link_id, ingest_agent_id, human_agent_id) = linked?;
        Ok(AgentIdentityLink {
            link_id,
            ingest_agent_id,
            human_agent_id,
        })
    }

    /// The key arms of `AIL03` the definer cannot decide (no BLAKE3 in
    /// PostgreSQL): the record's key must be the document ingest's name- or
    /// ORCID-derived author key of its stored name or ORCID, or the ingest must
    /// have `recorded` the node as an author it created, and never a system
    /// role's legacy public-constant key. `Some(message)` refuses.
    async fn author_key_refusal(
        conn: &mut sqlx::PgConnection,
        ingest: Uuid,
        recorded: bool,
    ) -> Result<Option<String>, DbError> {
        let row: Option<(Vec<u8>, Option<String>, Option<String>)> =
            sqlx::query_as("SELECT public_key, display_name, orcid FROM agents WHERE id = $1")
                .bind(ingest)
                .fetch_optional(&mut *conn)
                .await?;
        let Some((public_key, name, orcid)) = row else {
            return Ok(Some(format!(
                "AIL02: no agent {ingest}; nothing was changed"
            )));
        };
        if <[u8; 32]>::try_from(public_key.as_slice())
            .is_ok_and(|k| crate::is_reserved_author_key(&k))
        {
            return Ok(Some(format!(
                "AIL03: {ingest} holds a system role's legacy public-constant key, not a person \
                 author record created by document ingest; nothing was changed"
            )));
        }
        let (by_name, by_orcid) = crate::repos::agent_lookup::derived_key_evidence(
            &public_key,
            name.as_deref(),
            orcid.as_deref(),
        );
        if by_name || by_orcid || recorded {
            Ok(None)
        } else {
            Ok(Some(format!(
                "AIL03: {ingest} has no name- or ORCID-derived author key (the document \
                 ingest's did_key_for_author of its name or ORCID) and no author record of \
                 its ingest, so it is not a person author record created by document ingest; \
                 nothing was changed"
            )))
        }
    }

    /// Unlink `link` through migration 371's `epigraph_unlink_agent_identity`
    /// on `conn` (stamped; the caller commits): the row stays, with its revoke
    /// stamped, and the record may be linked again.
    ///
    /// # Errors
    /// `DbError::Refused`: `Authority` (AIL01) as [`Self::link_conn`]; `Input`
    /// for a missing argument or blank reason (AIL02) or an unknown link
    /// (AIL07); `State` for a link already unlinked (AIL08).
    /// `DbError::QueryFailed` otherwise.
    pub async fn unlink_conn(
        conn: &mut sqlx::PgConnection,
        link: Uuid,
        reason: &str,
    ) -> Result<AgentIdentityLink, DbError> {
        let (link_id, ingest_agent_id, human_agent_id): (Uuid, Uuid, Uuid) = sqlx::query_as(
            "SELECT link_id, ingest_agent_id, human_agent_id \
               FROM public.epigraph_unlink_agent_identity($1, $2)",
        )
        .bind(link)
        .bind(reason)
        .fetch_one(&mut *conn)
        .await
        .map_err(map_identity_link_error)?;
        Ok(AgentIdentityLink {
            link_id,
            ingest_agent_id,
            human_agent_id,
        })
    }

    /// The live links with either side in `agents` (at most 200), each only
    /// when the session `conn` is stamped as may see the link's human NAMED
    /// (migration 309's rule) or is privileged; otherwise the link is withheld
    /// entirely, so a card reads exactly as without it.
    ///
    /// # Errors
    /// `DbError::Refused { Input }` for more than 200 ids (AIL02);
    /// `DbError::QueryFailed` otherwise.
    pub async fn live_links_conn(
        conn: &mut sqlx::PgConnection,
        agents: &[Uuid],
    ) -> Result<Vec<LiveAgentIdentityLink>, DbError> {
        if agents.is_empty() {
            return Ok(Vec::new());
        }
        let rows: Vec<(Uuid, Uuid, Uuid, DateTime<Utc>)> = sqlx::query_as(
            "SELECT link_id, ingest_agent_id, human_agent_id, created_at \
               FROM public.epigraph_agent_identity_links_of($1::uuid[])",
        )
        .bind(agents)
        .fetch_all(&mut *conn)
        .await
        .map_err(map_identity_link_error)?;
        Ok(rows
            .into_iter()
            .map(
                |(link_id, ingest_agent_id, human_agent_id, created_at)| LiveAgentIdentityLink {
                    link_id,
                    ingest_agent_id,
                    human_agent_id,
                    created_at,
                },
            )
            .collect())
    }
}

#[cfg(test)]
mod author_naming_tests {
    use super::{AuthorNaming, AuthorNamingFacts};
    use uuid::Uuid;

    fn facts(
        armed: bool,
        enforced: bool,
        writer_human: Option<Uuid>,
        author_live_human: Option<Uuid>,
        author_any_human: Option<Uuid>,
    ) -> AuthorNamingFacts {
        AuthorNamingFacts {
            armed,
            enforced,
            writer_human,
            author_live_human,
            author_any_human,
        }
    }

    /// The trigger's verdicts, case by case. Mutations caught: dropping the
    /// arming short-circuit (an unarmed database refuses legacy cross-author
    /// writes), testing `enforced` for the cross-human case (a valve-off
    /// process admits another human's author, which 122 refuses on arming
    /// alone), ordering attribution before the writer check (an unbound
    /// writer gets OPL02, the trigger says OPL01), and admitting an author of
    /// no live human (a retired identity) while enforced.
    #[test]
    fn the_verdict_is_the_triggers_on_an_application_session() {
        let h = Some(Uuid::new_v4());
        let other = Some(Uuid::new_v4());
        let cases = [
            // (armed, enforced, writer, author live, author any) -> verdict
            (
                facts(true, true, h, h, h),
                AuthorNaming::Admitted,
                "one live human",
            ),
            (
                facts(true, true, h, other, other),
                AuthorNaming::OtherHuman,
                "another human",
            ),
            (
                facts(true, false, h, other, other),
                AuthorNaming::OtherHuman,
                "valve off, another human",
            ),
            (
                facts(true, true, None, other, other),
                AuthorNaming::Unbound,
                "unbound writer first",
            ),
            (
                facts(true, false, None, other, other),
                AuthorNaming::OtherHuman,
                "valve off, unbound writer, bound author",
            ),
            (
                facts(true, true, h, None, h),
                AuthorNaming::Unbound,
                "retired identity of the writer's human",
            ),
            (
                facts(true, false, h, None, h),
                AuthorNaming::Admitted,
                "valve off, retired identity",
            ),
            (
                facts(true, true, h, None, None),
                AuthorNaming::Unbound,
                "author bound to no human",
            ),
            (
                facts(true, false, None, None, None),
                AuthorNaming::Admitted,
                "valve off, both unbound",
            ),
            (
                facts(true, true, h, None, other),
                AuthorNaming::OtherHuman,
                "retired identity of another human",
            ),
            (
                facts(false, false, None, other, other),
                AuthorNaming::Admitted,
                "unarmed binds no author",
            ),
            (
                facts(false, false, h, other, other),
                AuthorNaming::Admitted,
                "unarmed, another human",
            ),
        ];
        for (f, want, case) in cases {
            assert_eq!(f.verdict(), want, "{case}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{provider_asserted_person_name, RunTokens};

    /// Migration 310's PVS codes, each answered by its kind with the
    /// database's text; anything else is the ordinary conversion.
    #[test]
    fn pvs_codes_are_answered_by_their_kind() {
        use crate::errors::fake_db::{error, shape};
        for (message, want) in [
            ("PVS01: x", "Refused(Authority): PVS01: x"),
            ("PVS02: x", "Refused(Input): PVS02: x"),
            ("PVS03: x", "QueryFailed"),
            ("PVS04: x", "Refused(State): PVS04: x"),
            ("PVS05: x", "Refused(Authority): PVS05: x"),
            ("VIS01: x", "QueryFailed"),
        ] {
            assert_eq!(
                shape(&super::map_profile_visibility_error(error(
                    "P0001", message
                ))),
                want,
                "{message}"
            );
        }
    }

    const EMAIL: Option<&str> = Some("ada.example@example.test");

    fn provider(name: &str) -> Option<String> {
        provider_asserted_person_name("human", "google:1234", name, EMAIL)
    }

    /// A provider-provisioned human client (`<provider>:<subject>`) with a
    /// real name gives that name, whitespace trimmed and collapsed.
    #[test]
    fn a_provider_name_is_used_trimmed_and_collapsed() {
        assert_eq!(provider("Ada Example").as_deref(), Some("Ada Example"));
        assert_eq!(
            provider("  Ada \t\n  Example  ").as_deref(),
            Some("Ada Example")
        );
    }

    /// The email fallback `provision.rs` stores when the provider sent no
    /// name, in any letter case, or anything carrying an `@`, is never a
    /// display name; neither is an empty or blank name.
    #[test]
    fn an_email_or_empty_name_is_never_used() {
        for bad in [
            "ada.example@example.test",
            "ADA.Example@Example.TEST",
            "someone@else.test",
            "Ada @ Example",
            "",
            "   ",
        ] {
            assert_eq!(provider(bad), None, "{bad:?}");
        }
        // With no recorded contact email the '@' rule alone still holds.
        assert_eq!(
            provider_asserted_person_name("human", "google:1", "a@b.test", None),
            None
        );
    }

    /// Control (Cc) and format (Cf) characters make a name spoofable (bidi
    /// overrides, zero-width characters, the BOM): such a name is not used.
    #[test]
    fn control_and_format_characters_refuse_the_name() {
        for bad in [
            "Ada\u{0007}Example",
            "Ada\u{202E}elpmaxE",
            "Ada\u{200B}Example",
            "\u{FEFF}Ada Example",
            "Ada\u{2066}Example",
            "Ada\u{00AD}Example",
            "Ada\u{E0041}Example",
        ] {
            assert_eq!(provider(bad), None, "{bad:?}");
        }
        // A non-ASCII letter is not a format character.
        assert_eq!(provider("Zoë Ångström").as_deref(), Some("Zoë Ångström"));
    }

    /// `agents.display_name` is varchar(255): 255 characters fit, 256 do not
    /// (counted in characters, as PostgreSQL counts varchar).
    #[test]
    fn the_name_fits_the_column_or_is_not_used() {
        let fits = "é".repeat(255);
        assert_eq!(provider(&fits).as_deref(), Some(fits.as_str()));
        assert_eq!(provider(&"é".repeat(256)), None);
    }

    /// Only a provider-provisioned HUMAN client qualifies: a DCR or legacy
    /// human registration (`epigraph_<hex>`, a client-chosen name), and any
    /// service or agent client, keep the placeholder.
    #[test]
    fn only_a_provider_human_client_qualifies() {
        assert_eq!(
            provider_asserted_person_name(
                "human",
                "epigraph_0123456789abcdef0123456789abcdef",
                "Ada Example",
                EMAIL
            ),
            None,
            "a DCR / legacy human registration chooses its own name"
        );
        for t in ["service", "agent"] {
            assert_eq!(
                provider_asserted_person_name(t, "google:1234", "Ada Example", EMAIL),
                None,
                "{t}"
            );
        }
    }

    /// OFF unless the value is exactly `on`: unset, empty, `true`, `1`, `yes`
    /// and a typo all leave delegated run tokens refused. Mutation caught:
    /// accepting any non-empty value.
    #[test]
    fn only_on_switches_run_tokens_on() {
        for off in [
            None,
            Some(""),
            Some("true"),
            Some("1"),
            Some("yes"),
            Some("onn"),
        ] {
            assert_eq!(RunTokens::parse(off), RunTokens::Off, "{off:?}");
        }
        for on in [Some("on"), Some(" ON "), Some("On")] {
            assert_eq!(RunTokens::parse(on), RunTokens::On, "{on:?}");
        }
        assert_eq!(RunTokens::default(), RunTokens::Off);
    }

    /// A value that is SET but neither `on` nor `off` is flagged (it reads as
    /// OFF silently otherwise); unset, blank, `on` and `off` in any case are
    /// not. Mutation caught: flagging nothing (an operator who typed `true`
    /// sees no warning) or flagging `off`.
    #[test]
    fn an_unrecognised_run_tokens_value_is_flagged() {
        for flagged in ["true", "1", "yes", "onn", "enabled"] {
            assert!(RunTokens::is_unrecognised(Some(flagged)), "{flagged:?}");
        }
        for quiet in [
            None,
            Some(""),
            Some("  "),
            Some("on"),
            Some(" ON "),
            Some("off"),
            Some("OFF"),
        ] {
            assert!(!RunTokens::is_unrecognised(quiet), "{quiet:?}");
        }
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn test_agent_crud(_pool: sqlx::PgPool) {
        // Placeholder: full CRUD coverage is in tests/agent_tests.rs
    }
}

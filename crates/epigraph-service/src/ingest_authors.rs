//! Deterministic document-ingest authors (backlog 94cc12db).
//!
//! Called by the one document walk (`super::walk`'s `walk_document`), at
//! both of its levels: the full ingest (`do_ingest_document`, behind
//! `ingest_document` / `ingest_document_inline` and the CLI bin) and the spine
//! (`do_ingest_document_spine`). The two walks used to carry two copies of the
//! same name-derived loop, and were later folded into one (backlog 3716a30b).
//!
//! # Resolution, per real (non-placeholder) author
//!
//! * `agent_id` given: the author IS that agent. It must exist and must not be
//!   a registered system identity, a role node, or hold a system role's
//!   legacy key (migration 148: a document never names a system identity as
//!   its author), and it must not be another author's name-derived node in
//!   the same document. Anything else refuses the whole ingest, naming
//!   `source.authors[i].agent_id`. The id is read under `agents_identity` on
//!   the walk's stamped transaction (every unscoped agent, and since
//!   migration 405 a group's author node only for that group's members), so
//!   "exists" is "visible to the caller". An id whose record was merged into
//!   another one is the record that stays (`AgentRepository::merged_into`), as
//!   it is for the tools that read an agent.
//! * `orcid` given: the author is the node the ingest recorded for that
//!   ORCID, created and recorded when there is none, whatever the spelling
//!   (`super::author_nodes`). A node that carries another name than the
//!   document's keeps it, and the entry reports it (`stored_name`). Two ORCIDs are two authors; one ORCID on two
//!   entries is refused, and so is an `orcid` beside an `agent_id`.
//!   `agents.orcid`, which an agent states about itself, is never read or
//!   written here, so an agent's profile neither attracts a paper nor is
//!   disclosed by one.
//! * Neither given: the author is known by name only, and is a node the ingest
//!   itself created for that name (reused, or created). A `team` or `private`
//!   ingest's author is its owning group's own node for that name instead
//!   (migration 405, [`author_scope`]): read by the group's members only, one
//!   per name per group, never the public node. The walk never attaches the
//!   author to another agent that merely shares the name: a name
//!   collision would otherwise put every `asserts` edge of a stranger's paper
//!   on a real person's node. Those agents are reported as `candidates`
//!   (`status: "ambiguous"`). A node this document already lists that cannot
//!   be shown to be the ingest's own stays listed and gets nothing new
//!   (`action: "kept_unverified"`). The one exception is a re-ingest of a
//!   document whose author THIS ingester attached by `agent_id` or `orcid`
//!   earlier: the name-only entry of that same name (case, spacing and ASCII
//!   punctuation aside) keeps that author (`action: "kept_attached"` /
//!   `"kept_orcid"`) instead of adding a name-only node beside it, while the
//!   name is one entry of the document and one author of it, as THIS ingester
//!   listed them. When this ingester gave several authors of the name and the
//!   entries are no more than those, nothing says which is meant: no author is
//!   added, and the entry stands for the one at its position with nothing new
//!   for anyone (`action: "kept_ambiguous"`). With more entries than authors,
//!   or an author this ingester lists by the name alone, the name path runs.
//!   The exact spelling tells no more than another of the same name. Another
//!   ingester's attachment, pending or not, is that ingester's word and is not
//!   kept for the next one: the next one's name path runs and the earlier
//!   agent is reported in `also_at_position`.
//!   Which ingester made an attachment is read from the edge's
//!   ingest-written marker, so one written before the marker existed is kept
//!   for nobody. A name-derived node an operator replacement removed from
//!   the paper is never credited again by the name path (`action:
//!   "retracted_name_key"`, no `asserts`); the replacing agent is reported in
//!   `also_at_position`. "Removed by a replacement" is read only from the
//!   replacement's own record: the replacing author's `authored` edge names
//!   the node it replaced (`epigraph_db::AUTHORED_REPLACES_KEY`), or, when
//!   that author already had an `authored` edge here (a signed edge is never
//!   edited), a separate signed `author_replacement` edge does
//!   (`epigraph_db::record_author_replacement_signed_conn`). Only the
//!   maintenance replacement writes either. Any other retraction, and any match
//!   by position or spelling, is no replacement.
//!
//! # Who asserts the claims (the explicit-author rule)
//!
//! Naming an agent as an author is the INGESTER's statement. It becomes that
//! agent's own `asserts` edges only when the ingester speaks for it: the
//! agent is the ingester's write identity (`attribution: "caller"`), or the
//! ingester is the human that agent acts for (`epigraph_human_of(agent,
//! true)`, `attribution: "operated_by_caller"`). For any other agent
//! (`attribution: "pending_countersign"`) the walk writes ONLY
//! `agent --authored--> paper`, marked with `pending_countersign: true` and
//! `ingested_by: <the ingester>`, and no `asserts` edge from that agent onto
//! any claim; the agent card does not count that paper until the person
//! countersigns. [`check_explicit_author_ids`] decides it, so the handlers'
//! preflight and the walk's transaction decide it the same way. Every ingest
//! principal keeps an `authored` row of its own, so only THIS ingester's
//! stored authorship of the agent on the paper bears on what it writes
//! ([`effective_attribution`]): its own pending row stays pending (no
//! application session can rewrite an agent's edge; only the named agent or
//! its live operator clears it, through `countersign_authorship`, which
//! labels the row rather than editing it), while another principal's row,
//! pending or confirmed, neither
//! confirms this ingester's naming nor blocks the person's own.
//!
//! # Replacing the name-derived author on a re-ingest
//!
//! An `ambiguous` result is fixed by re-ingesting with `agent_id`, which
//! REPLACES the name-derived author; it never adds the chosen agent beside
//! it. When the document already lists THIS entry's own name-derived node
//! (the node its spelling derives, attached by the name path), the walk
//! retracts that node's `authored` edge on this paper and its `asserts` edges
//! onto this paper's claims (never a claim another paper it authors also
//! asserts), and reports it in `replaced`.
//!
//! Those edges have an agent endpoint, so migration 120 leaves them
//! `('public', world)`: administrative, owned by no writer, and no
//! application session may retract them (117's owner-scoped UPDATE matches no
//! row). On an MCP server the replacement is therefore REFUSED, before
//! anything is written, with the remedy: re-run that ingest through the
//! operator `ingest-document` CLI, whose ingest runs on the maintenance
//! connection and performs it, or omit `agent_id`. Any other author already
//! at the same position is left alone and reported in `also_at_position`.
//!
//! The report carries public fields only (id, `display_name`, match tier,
//! `created_at`), never a card's viewer-computed facts.
//!
//! # An ORCID that arrives later
//!
//! A document whose author is so far known by name only, re-ingested with that
//! author's `orcid` under the same spelling, REPLACES the name-only node in the
//! same way: on the operator's maintenance connection, or where the session
//! may write those edges and every one of them is this ingester's own. Where
//! the edges are this ingester's own but it may not write them, the ingest is
//! refused before anything is written, naming the operator CLI. Where another
//! ingester listed the name-only author, its word stands: the ORCID's author
//! is added beside it and the entry reports it in `also_at_position`.

use std::collections::{BTreeSet, HashMap, HashSet};

use uuid::Uuid;

use super::author_nodes::{
    find, find_or_create, listed_by_name, name_identity, name_key, same_name, Document, Found,
    Identity,
};
use super::{AuthorCandidate, IngestAuthorReport, ReplacedAuthor};
use crate::errors::{internal_error, invalid_params, ServiceError};
use epigraph_db::visibility::Viewer;
use epigraph_db::{
    AgentDisclosureRepository, AgentLookupRepository, AgentRepository, AuthorNode, AuthorRecord,
    DbError, IngestAuthorRepository, MayCredit, PaperAuthorEdge, PaperRepository, SpeaksFor,
};
use epigraph_ingest::common::schema::AuthorEntry;

/// Most candidates listed per author.
pub const AUTHOR_CANDIDATE_LIMIT: usize = 10;

/// The ingester's write identity is the named agent.
pub const ATTRIBUTION_CALLER: &str = "caller";
/// The ingester is the human the named agent acts for.
pub const ATTRIBUTION_OPERATED: &str = "operated_by_caller";
/// Anyone else: `authored` only, awaiting the person's countersignature.
pub const ATTRIBUTION_PENDING: &str = "pending_countersign";
/// The name path (no `agent_id`): the name-derived node, as always.
pub const ATTRIBUTION_NAME_DERIVED: &str = "name_derived";
/// The author is matched on the ORCID the document gives.
pub const ATTRIBUTION_ORCID: &str = "orcid";
/// This ingester's OWN earlier attachment of this agent to this paper, NOT
/// pending (written while it spoke for the agent), re-named after it no
/// longer does: the row stays as written, and this call writes no `asserts`
/// for it. Never reported for another principal's row.
pub const ATTRIBUTION_CONFIRMED: &str = "confirmed";

/// An explicit `agent_id` that passed every check, and whether the ingester
/// speaks for it.
pub struct ExplicitAuthor {
    pub node: AuthorNode,
    /// [`ATTRIBUTION_CALLER`], [`ATTRIBUTION_OPERATED`] or
    /// [`ATTRIBUTION_PENDING`].
    pub attribution: &'static str,
}

/// One author the walk will attach: its original index, the agent, what to
/// write, and the report entry.
pub struct ResolvedAuthor {
    pub idx: usize,
    pub agent_id: Uuid,
    /// Write this agent's `asserts` edges onto the document's claims.
    pub asserts: bool,
    /// Mark the `authored` edge as an explicit attachment.
    pub explicit: bool,
    /// Mark the `authored` edge as awaiting the person's countersignature.
    pub pending: bool,
    /// Write this author's `authored` edge and name it in the claims' ingest
    /// records. False only for a node the document already lists and that
    /// cannot be shown to be the ingest's own ([`Found::Unproven`]).
    pub credited: bool,
    /// Who the ingest says this node is, recorded on its `authored` edge;
    /// `None` for an agent the ingest did not create.
    pub record: Option<AuthorRecord>,
    pub report: IngestAuthorReport,
}

impl ResolvedAuthor {
    /// The name-derived author this walk's retraction took off the paper for
    /// this one: `Some` only when an `authored` edge was actually retracted,
    /// which only a maintenance connection can do.
    #[must_use]
    pub fn replaced_author(&self) -> Option<Uuid> {
        self.report
            .replaced
            .as_ref()
            .filter(|r| r.authored_edges_retracted > 0)
            .and_then(|r| r.agent_id.parse().ok())
    }
}

/// The `authored` edge properties for one resolved author.
pub fn authored_edge_properties(
    resolved: &ResolvedAuthor,
    author: &AuthorEntry,
    ingester: Uuid,
) -> serde_json::Value {
    let mut props = serde_json::json!({
        // The ORIGINAL extraction index: it can have gaps where a placeholder
        // author was dropped ([Unknown, Alice] gives Alice position 1 and no
        // edge position 0).
        "position": resolved.idx,
        "role": author.roles.first().map_or("author", String::as_str),
        "affiliations": author.affiliations,
    });
    // Name-derived edges keep the exact shape they always had.
    if resolved.explicit {
        props[epigraph_db::AUTHORED_EXPLICIT_KEY] = serde_json::Value::Bool(true);
        props[epigraph_db::AUTHORED_NAME_KEY] = serde_json::Value::String(author.name.clone());
    }
    if resolved.pending {
        props[epigraph_db::AUTHORED_PENDING_KEY] = serde_json::Value::Bool(true);
        props[epigraph_db::AUTHORED_INGESTED_BY_KEY] =
            serde_json::Value::String(ingester.to_string());
    }
    // The replacement's own record of which name-derived author it removed:
    // written only when this walk's retraction actually retracted that
    // author's `authored` edge (only a maintenance connection can), and the
    // one signal a later name path reads to withhold the removed author's
    // credit (`PaperRepository::retracted_author_ids_conn`). When this edge
    // deduplicates onto one the author already has, the walk writes the same
    // key on a record of its own instead.
    if let Some(replaced) = resolved.replaced_author() {
        props[epigraph_db::AUTHORED_REPLACES_KEY] = serde_json::Value::String(replaced.to_string());
    }
    props
}

/// The caller-payload half of the check, before any database access: each
/// `agent_id` parses, is not on a placeholder name, and is not repeated.
pub fn parse_explicit_author_ids(
    authors: &[AuthorEntry],
) -> Result<Vec<Option<Uuid>>, ServiceError> {
    epigraph_ingest::common::schema::parse_author_agent_ids(authors).map_err(invalid_params)
}

/// [`parse_explicit_author_ids`] for `orcid`: each is a valid ORCID, not on
/// a placeholder name or beside an `agent_id`, and not repeated.
pub fn parse_author_orcids(authors: &[AuthorEntry]) -> Result<Vec<Option<String>>, ServiceError> {
    epigraph_ingest::common::schema::parse_author_orcids(authors).map_err(invalid_params)
}

/// The scope a document ingest's name-path authors live in (migration 405,
/// backlog 34864fb5): `None` for a PUBLIC ingest, whose author is the
/// world-readable node holding the name's key, as before; the owning group
/// for a `team` or `private` ingest, whose author is that group's OWN node
/// for the name (`AgentRepository::create_group_author_conn`), never the
/// public one: crediting the public node from a non-public ingest would show
/// every reader the name, and a new name would become a world-readable row.
///
/// # Errors
/// `internal_error` for an undeclared tenancy, which the walk never passes
/// (its plan refuses it first).
pub fn author_scope(decl: epigraph_core::TenancyDecl) -> Result<Option<Uuid>, ServiceError> {
    match decl {
        epigraph_core::TenancyDecl::Declared {
            visibility: epigraph_core::Visibility::Public,
            ..
        } => Ok(None),
        epigraph_core::TenancyDecl::Declared { owner_group_id, .. } => Ok(Some(owner_group_id)),
        epigraph_core::TenancyDecl::Inherited => Err(crate::errors::internal_error_text(
            "document ingest: the ingest's tenancy did not resolve to an owner group",
        )),
    }
}

/// Which of `agents` the ingester `writer` speaks for, and how: the agent is
/// `writer` itself, or `writer` is the human it acts for through a binding in
/// force ([`AgentRepository::speaks_for`], the rule `POST /api/v1/edges`
/// applies to an agent-sourced `asserts` too).
async fn attributions(
    conn: &mut sqlx::PgConnection,
    writer: Uuid,
    agents: &[Uuid],
) -> Result<HashMap<Uuid, &'static str>, ServiceError> {
    let how = AgentRepository::speaks_for(&mut *conn, writer, agents)
        .await
        .map_err(internal_error)?;
    Ok(agents
        .iter()
        .map(|a| {
            let how = match how.get(a) {
                Some(SpeaksFor::Itself) => ATTRIBUTION_CALLER,
                Some(SpeaksFor::Operator) => ATTRIBUTION_OPERATED,
                None => ATTRIBUTION_PENDING,
            };
            (*a, how)
        })
        .collect())
}

/// The attribution an explicit or kept author is reported and written with,
/// given this ingester's relation to it (`how`, from [`attributions`]) and
/// THIS INGESTER's own stored in-force authorship of that agent on the paper
/// (`own`: the row whose ingest-written marker names `writer`), if any.
///
/// Every ingest principal keeps an `authored` row of its own
/// (`epigraph_db::ingest_written`), so the walk writes and reports only its
/// own word. Another principal's row, confirmed or pending, never decides
/// this ingester's attribution: a stranger naming a person who authored the
/// paper themselves still writes a PENDING row of the stranger's own, and a
/// person attaching themselves after a stranger's pending naming writes their
/// own confirmed row and asserts.
///
/// This ingester's own pending row stays pending (the writer deduplicates
/// onto it, and no application session can rewrite an agent's edge, so
/// reporting anything else would contradict what readers see), and writes no
/// `asserts`. Its own confirmed row, written while it spoke for the agent,
/// stays confirmed, but writes no new `asserts` once it no longer does.
/// Returns `(attribution, asserts, pending_by)`.
fn effective_attribution(
    how: &'static str,
    own: Option<&PaperAuthorEdge>,
    writer: Uuid,
) -> (&'static str, bool, Option<Uuid>) {
    match own {
        Some(e) if e.pending => (ATTRIBUTION_PENDING, false, e.ingested_by),
        Some(_) if how == ATTRIBUTION_PENDING => (ATTRIBUTION_CONFIRMED, false, None),
        _ if how == ATTRIBUTION_PENDING => (ATTRIBUTION_PENDING, false, Some(writer)),
        _ => (how, true, None),
    }
}

/// The database half: every explicit `agent_id` names an agent that may be
/// attached as an author, and whether the ingester `writer` speaks for it
/// (the explicit-author rule, module doc). Returns it by author index.
///
/// Runs on the connection the caller holds: the handlers' synchronous
/// preflight (so the queued path refuses before it answers `queued`) and
/// the walk's own transaction, so both decide the same way.
pub async fn check_explicit_author_ids(
    conn: &mut sqlx::PgConnection,
    authors: &[AuthorEntry],
    writer: Uuid,
) -> Result<HashMap<usize, ExplicitAuthor>, ServiceError> {
    let ids = parse_explicit_author_ids(authors)?;
    let mut given: Vec<(usize, Uuid)> = ids
        .iter()
        .enumerate()
        .filter_map(|(i, id)| id.map(|id| (i, id)))
        .collect();
    if given.is_empty() {
        return Ok(HashMap::new());
    }
    let mut stands_for: HashMap<Uuid, usize> = HashMap::with_capacity(given.len());
    for (i, id) in &mut given {
        if let Some(into) = AgentRepository::merged_into(&mut *conn, *id)
            .await
            .map_err(internal_error)?
        {
            *id = into;
        }
        // The ids as given are different ones (`parse_explicit_author_ids`).
        if let Some(first) = stands_for.insert(*id, *i) {
            return Err(two_entries_one_agent(first, *i));
        }
    }
    let wanted: Vec<Uuid> = given.iter().map(|(_, id)| *id).collect();
    let mut nodes: HashMap<Uuid, AuthorNode> = HashMap::new();
    for chunk in
        wanted.chunks(usize::try_from(epigraph_db::agent_lookup::CANDIDATE_POOL).unwrap_or(200))
    {
        for node in AgentLookupRepository::author_nodes(conn, chunk)
            .await
            .map_err(internal_error)?
        {
            nodes.insert(node.id, node);
        }
    }
    // The name-derived key of every name-path entry: an explicit id equal to
    // one of them would make two entries one agent, and the walk would write
    // one `authored` edge for two positions.
    let name_path_keys: Vec<(usize, [u8; 32])> = authors
        .iter()
        .enumerate()
        .filter(|(i, a)| ids[*i].is_none() && a.orcid.is_none() && !a.is_placeholder())
        .map(|(i, a)| (i, name_key(&a.name)))
        .collect();
    let mut out = HashMap::with_capacity(given.len());
    for (i, id) in given {
        let Some(node) = nodes.remove(&id) else {
            return Err(invalid_params(format!(
                "source.authors[{i}].agent_id {id}: no agent has this id (find one with \
                 find_agent, or omit agent_id to use the name)"
            )));
        };
        if node.is_registered_system || node.has_reserved_key {
            return Err(invalid_params(format!(
                "source.authors[{i}].agent_id {id}: a registered system identity cannot be a \
                 document's author"
            )));
        }
        if node.is_role_node {
            return Err(invalid_params(format!(
                "source.authors[{i}].agent_id {id}: a role node cannot be a document's author; \
                 name the person who holds the role"
            )));
        }
        // One key can stand for several names, so the node's name decides.
        // An entry whose node this is under another name it had is refused
        // where the entries are resolved.
        if let Some((j, _)) = name_path_keys.iter().find(|(j, k)| {
            k.as_slice() == node.public_key.as_slice()
                && same_name(node.display_name.as_deref(), &authors[*j].name)
        }) {
            return Err(invalid_params(format!(
                "source.authors[{i}].agent_id {id} is the name-derived author of \
                 source.authors[{j}] ({:?}): two authors cannot be one agent. Give \
                 source.authors[{j}] its own agent_id, or drop one of the two entries",
                authors[*j].name
            )));
        }
        out.insert(i, (node, ATTRIBUTION_PENDING));
    }
    let explicit_ids: Vec<Uuid> = out.values().map(|(n, _)| n.id).collect();
    let how = attributions(conn, writer, &explicit_ids).await?;
    Ok(out
        .into_iter()
        .map(|(i, (node, _))| {
            let attribution = how.get(&node.id).copied().unwrap_or(ATTRIBUTION_PENDING);
            (i, ExplicitAuthor { node, attribution })
        })
        .collect())
}

/// What the entries that say who their author is (an `agent_id` or an
/// `orcid`) did to the name-only authors the document listed.
#[derive(Default)]
struct Replaced {
    /// The name-only author retracted for an entry, by author index.
    done: HashMap<usize, ReplacedAuthor>,
    /// The name-only author another ingester listed, left beside an `orcid`
    /// entry, by author index.
    beside: HashMap<usize, Uuid>,
}

/// For each author with an `agent_id` or an `orcid`, retract THIS entry's own
/// name-only node from `paper_id` when an earlier name-path ingest attached it
/// (module doc), and return what was retracted by author index. Run on the
/// walk's transaction, and on the preflight's (rolled back) so a refusal
/// reaches the queued caller. `doc.edges` is
/// [`PaperRepository::author_edges_conn`] of the paper.
#[allow(clippy::too_many_arguments)]
async fn retract_replaced_name_nodes(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    doc: &Document<'_>,
    paper_id: Uuid,
    authors: &[AuthorEntry],
    explicit: &HashMap<usize, ExplicitAuthor>,
    orcids: &[Option<String>],
    writer: Uuid,
) -> Result<Replaced, ServiceError> {
    let mut out = Replaced::default();
    let named = |i: usize| explicit.contains_key(&i) || orcids[i].is_some();
    // A node another name-only entry of THIS document resolves to stays.
    let by_name_here: HashSet<Identity> = authors
        .iter()
        .enumerate()
        .filter(|(i, a)| !named(*i) && !a.is_placeholder())
        .map(|(_, a)| Identity::of(&a.name, None))
        .collect();
    // (is the entry at its name-only node's position, index, node): of two
    // entries with one spelling, the one at the node's position replaces it.
    let mut found: Vec<(bool, usize, Uuid)> = Vec::new();
    for (i, a) in authors.iter().enumerate() {
        if !named(i) || by_name_here.contains(&Identity::of(&a.name, None)) {
            continue;
        }
        // Only a node the NAME path attached: an attachment by agent_id or
        // ORCID is someone's deliberate choice and is never undone here.
        if let Some(node) = listed_by_name(conn, viewer, doc, &a.name).await? {
            let here = doc
                .edges
                .iter()
                .any(|e| e.agent_id == node && e.by_name() && e.position == i64::try_from(i).ok());
            found.push((!here, i, node));
        }
    }
    found.sort_unstable();
    let mut settled: HashSet<Uuid> = HashSet::new();
    for (_, i, node_id) in found {
        let chosen = explicit.get(&i).map(|e| e.node.id);
        if chosen == Some(node_id) || !settled.insert(node_id) {
            continue;
        }
        // Another ingester's authorship is replaced only by the operator.
        if chosen.is_none()
            && !viewer.is_bypass()
            && doc
                .edges
                .iter()
                .any(|e| e.agent_id == node_id && e.written_by != Some(writer))
        {
            out.beside.insert(i, node_id);
            continue;
        }
        let (authored, asserts) =
            match PaperRepository::retract_author_conn(&mut *conn, viewer, paper_id, node_id).await
            {
                Ok(n) => n,
                Err(DbError::WriteRefused { .. }) => {
                    let (field, value) = chosen.map_or_else(
                        || ("orcid", orcids[i].clone().unwrap_or_default()),
                        |id| ("agent_id", id.to_string()),
                    );
                    return Err(invalid_params(format!(
                        "source.authors[{i}].{field} {value}: this document already lists \
                         {node_id}, the name-derived author for {:?}, and the {field} would \
                         REPLACE it (retract its authored edge and its asserts edges on this \
                         document), not add a second author beside it. Those edges are \
                         administrative (an agent's edges belong to no writer), so this \
                         session cannot retract them, and nothing was written. To replace \
                         it, run this ingest through the operator ingest-document CLI (it \
                         runs on the maintenance connection); or omit {field} to keep the \
                         name-derived author",
                        authors[i].name
                    )));
                }
                Err(e) => return Err(internal_error(e)),
            };
        out.done.insert(
            i,
            ReplacedAuthor {
                agent_id: node_id.to_string(),
                authored_edges_retracted: authored,
                asserts_edges_retracted: asserts,
            },
        );
    }
    Ok(out)
}

/// The handlers' synchronous preflight of the document's authors, on the
/// transaction it opens and rolls back: [`check_explicit_author_ids`], the
/// ORCIDs, and, when the document's `papers` row already exists, the
/// replacement [`resolve_document_authors`] will make, so an author whose
/// name-derived node this caller cannot retract is refused before anything is
/// queued. An `agent_id` that is the node another entry's ORCID or name
/// resolves to is refused here too.
pub async fn preflight_document_authors(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    scope: Option<Uuid>,
    authors: &[AuthorEntry],
    writer: Uuid,
    paper_id: Option<Uuid>,
) -> Result<(), ServiceError> {
    let orcids = parse_author_orcids(authors)?;
    let explicit = check_explicit_author_ids(conn, authors, writer).await?;
    if explicit.is_empty() && orcids.iter().all(Option::is_none) {
        return Ok(());
    }
    let edges = match paper_id {
        Some(paper_id) => PaperRepository::author_edges_conn(conn, viewer, paper_id)
            .await
            .map_err(internal_error)?,
        None => Vec::new(),
    };
    let doc = Document {
        scope,
        edges: &edges,
        removed: &HashSet::new(),
    };
    for (j, a) in authors.iter().enumerate() {
        if explicit.is_empty() || explicit.contains_key(&j) || a.is_placeholder() {
            continue;
        }
        let identity = Identity::of(&a.name, orcids[j].as_deref());
        let Some(found) = find(conn, viewer, &doc, &identity, &a.name).await? else {
            continue;
        };
        if let Some((i, _)) = explicit.iter().find(|(_, e)| e.node.id == found.id()) {
            return Err(two_entries_one_agent((*i).min(j), (*i).max(j)));
        }
    }
    if let Some(paper_id) = paper_id {
        retract_replaced_name_nodes(
            conn, viewer, &doc, paper_id, authors, &explicit, &orcids, writer,
        )
        .await?;
    }
    Ok(())
}

/// How `writer`'s document uses one name, whatever its case and spacing
/// ([`name_identity`]): what decides whether a name-only entry keeps an author
/// this ingester gave by `agent_id` or ORCID.
struct NameUse {
    /// This call's entries of the name.
    entries: usize,
    /// Those that do not name one of `given` by `agent_id` or ORCID.
    open_entries: usize,
    /// The authors `writer` gave by `agent_id` or ORCID under it.
    given: HashSet<Uuid>,
    /// How many of them no entry of this call names, under any spelling.
    open_given: usize,
    /// `writer` also lists an author known by the name alone.
    by_name: bool,
}

impl NameUse {
    /// `own` is every edge not known to be another ingester's, and
    /// `listed_by_name` whether [`listed_by_name`] finds one of them. `named`
    /// is the agent of each entry that names a known one ([`named_agents`]).
    fn of(
        authors: &[AuthorEntry],
        named: &HashMap<usize, Uuid>,
        own: &[PaperAuthorEdge],
        writer: Uuid,
        name: &str,
        listed_by_name: bool,
    ) -> Self {
        let identity = name_identity(name);
        let given: HashSet<Uuid> = own
            .iter()
            .filter(|e| e.written_by == Some(writer) && given_under(e, &identity))
            .map(|e| e.agent_id)
            .collect();
        let entries: Vec<usize> = (0..authors.len())
            .filter(|i| {
                !authors[*i].is_placeholder() && name_identity(&authors[*i].name) == identity
            })
            .collect();
        Self {
            entries: entries.len(),
            open_entries: entries
                .iter()
                .filter(|i| !named.get(i).is_some_and(|id| given.contains(id)))
                .count(),
            open_given: given
                .iter()
                .filter(|id| !named.values().any(|n| n == *id))
                .count(),
            given,
            by_name: listed_by_name
                || own
                    .iter()
                    .any(|e| e.recorded_name.as_deref() == Some(identity.as_str())),
        }
    }

    /// One entry and one author: a name-only entry is that same entry, given
    /// with less. The authors other entries name count too: an entry is not
    /// credited as the one author left over.
    fn sole(&self) -> bool {
        self.entries == 1 && self.given.len() == 1 && !self.by_name
    }

    /// Every entry can be one of the authors already given that no other entry
    /// names, though which one is not said: two people can share a spelling,
    /// and a list can be reordered. No entry needs an author of its own, and
    /// none is credited.
    fn no_new_author(&self) -> bool {
        self.open_entries <= self.open_given && !self.by_name
    }
}

/// Whether `e` was given by `agent_id` or ORCID for a name of `identity`.
fn given_under(e: &PaperAuthorEdge, identity: &str) -> bool {
    [&e.author_name, &e.orcid_spelling]
        .into_iter()
        .flatten()
        .any(|n| name_identity(n) == identity)
}

/// The agent each entry names by `agent_id`, or by an ORCID the ingest already
/// has an author for: no other entry of the call is that author. The ORCIDs
/// are looked up only when `writer` gave an author of the document earlier:
/// nothing else is kept for a name-only entry.
async fn named_agents(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    doc: &Document<'_>,
    authors: &[AuthorEntry],
    explicit: &HashMap<usize, ExplicitAuthor>,
    orcids: &[Option<String>],
    writer: Uuid,
) -> Result<HashMap<usize, Uuid>, ServiceError> {
    let mut named: HashMap<usize, Uuid> = explicit.iter().map(|(i, e)| (*i, e.node.id)).collect();
    if !doc
        .edges
        .iter()
        .any(|e| e.written_by == Some(writer) && (e.explicit || e.orcid_spelling.is_some()))
    {
        return Ok(named);
    }
    for (i, orcid) in orcids.iter().enumerate() {
        if orcid.is_none() {
            continue;
        }
        let identity = Identity::of(&authors[i].name, orcid.as_deref());
        if let Some(found) = find(conn, viewer, doc, &identity, &authors[i].name).await? {
            named.insert(i, found.id());
        }
    }
    Ok(named)
}

/// Which entries, and what to do; not which node they share or what it is
/// known by.
fn two_entries_one_agent(first: usize, second: usize) -> ServiceError {
    invalid_params(format!(
        "source.authors[{first}] and source.authors[{second}] cannot be told apart as two \
         authors. Check the agent_id, orcid and name of both, or drop one of them"
    ))
}

/// The locks (`IngestAuthorRepository::hold_identities_conn`) that keep every
/// PUBLIC author record this ingest may credit from being merged away until it
/// commits: what `authors` say, and every identity under which one of the
/// records they can come to is publicly recorded. Those are the agents given by
/// id, the authors `paper_id` lists and, for a public ingest, the records and
/// the key holders of the ORCIDs and names; a group's ingest looks those up
/// among its own nodes.
///
/// None when no entry names an author.
pub async fn author_merge_locks(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    scope: Option<Uuid>,
    authors: &[AuthorEntry],
    paper_id: Option<Uuid>,
) -> Result<BTreeSet<String>, ServiceError> {
    let orcids = parse_author_orcids(authors)?;
    let mut locks = BTreeSet::new();
    let mut may = MayCredit {
        agents: parse_explicit_author_ids(authors)?
            .into_iter()
            .flatten()
            .collect(),
        listed_on: paper_id,
        ..MayCredit::default()
    };
    if authors.iter().all(AuthorEntry::is_placeholder) {
        return Ok(locks);
    }
    if scope.is_none() {
        for (a, orcid) in authors.iter().zip(&orcids) {
            if a.is_placeholder() {
                continue;
            }
            let identity = Identity::of(&a.name, orcid.as_deref());
            locks.insert(identity.lock_name(None));
            match identity {
                Identity::Orcid(orcid) => may.orcids.push(orcid),
                Identity::Name(name) => {
                    may.names.push(name);
                    may.keys.push(name_key(&a.name).to_vec());
                }
            }
        }
    }
    locks.extend(
        IngestAuthorRepository::merge_identities_conn(conn, viewer, &may)
            .await
            .map_err(internal_error)?,
    );
    Ok(locks)
}

/// Resolve every author of a document to the agent its edges come from, on
/// the walk's transaction (module doc), under [`author_merge_locks`].
/// Placeholder names and authors that
/// resolve to a system identity are skipped, as before (and logged); every
/// other author gets one [`ResolvedAuthor`]. `writer` is the ingester's write
/// identity; `paper_id` the document's `papers` row.
// `scope` is the eighth: the walk's tenancy decides which node a name is.
#[allow(clippy::too_many_arguments)]
pub async fn resolve_document_authors(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    scope: Option<Uuid>,
    authors: &[AuthorEntry],
    writer: Uuid,
    paper_id: Uuid,
    tool_name: &'static str,
    paper_title: &str,
) -> Result<Vec<ResolvedAuthor>, ServiceError> {
    let orcids = parse_author_orcids(authors)?;
    let explicit = check_explicit_author_ids(conn, authors, writer).await?;
    // The document's authors as earlier ingests left them.
    let edges = if authors.is_empty() {
        Vec::new()
    } else {
        PaperRepository::author_edges_conn(conn, viewer, paper_id)
            .await
            .map_err(internal_error)?
    };
    let Replaced {
        done: mut replaced,
        beside,
    } = retract_replaced_name_nodes(
        conn,
        viewer,
        &Document {
            scope,
            edges: &edges,
            removed: &HashSet::new(),
        },
        paper_id,
        authors,
        &explicit,
        &orcids,
        writer,
    )
    .await?;
    let retracted: HashSet<Uuid> = replaced
        .values()
        .filter_map(|r| r.agent_id.parse().ok())
        .collect();
    let edges: Vec<PaperAuthorEdge> = edges
        .into_iter()
        .filter(|e| !retracted.contains(&e.agent_id))
        .collect();
    // An explicit attachment an earlier ingest made, by the name it was made
    // for: a name-only entry of that name keeps it while the name is
    // `NameUse::sole`. Each earlier edge is kept by at most one entry, and
    // never when this call names that agent itself, by id or ORCID: a re-run
    // of the same extraction must resolve exactly as the first run did.
    let named = named_agents(
        conn,
        viewer,
        &Document {
            scope,
            edges: &edges,
            removed: &HashSet::new(),
        },
        authors,
        &explicit,
        &orcids,
        writer,
    )
    .await?;
    let this_call: HashSet<Uuid> = named.values().copied().collect();
    // Authors an operator replacement removed from this paper (the
    // replacement's own record names them, `retracted_author_ids_conn`) and
    // that hold no in-force authorship of it now: the name path never
    // credits one again (see the name path below).
    let removed_here: HashSet<Uuid> = if authors.is_empty() {
        HashSet::new()
    } else {
        PaperRepository::retracted_author_ids_conn(conn, viewer, paper_id)
            .await
            .map_err(internal_error)?
            .into_iter()
            .filter(|id| !edges.iter().any(|e| e.agent_id == *id))
            .collect()
    };
    // Another ingester's explicit attachment matched by SPELLING is a
    // name-to-id answer: reported only when its agent is named to this caller
    // (migration 309, on the ingest's stamped transaction). An unnamed human
    // must not be found by name (spec 7 row A6, finding L3); the
    // same-position report below (`at_position`, whatever the spelling) is
    // the DOI-plus-position exposure already accepted (spec 15.R3).
    let foreign_spelled: Vec<Uuid> = edges
        .iter()
        .filter(|e| e.explicit && e.author_name.is_some() && e.written_by != Some(writer))
        .map(|e| e.agent_id)
        .collect();
    let named_to_caller: HashSet<Uuid> =
        epigraph_db::AgentDisclosureRepository::disclosure(conn, &foreign_spelled)
            .await
            .map_err(internal_error)?
            .into_iter()
            .filter(|(_, d)| d.named)
            .map(|(id, _)| id)
            .collect();
    let mut taken: HashSet<Uuid> = HashSet::new();
    let mut kept: HashMap<usize, Uuid> = HashMap::new();
    // Earlier explicit attachments by this spelling that are NOT kept for
    // this ingester: reported in `also_at_position`, wherever they sit.
    let mut declined: HashMap<usize, Vec<Uuid>> =
        beside.into_iter().map(|(i, id)| (i, vec![id])).collect();
    // The author THIS ingester matched on an ORCID for this spelling earlier:
    // `(node, ORCID)` by author index, kept while the name is `NameUse::sole`.
    let mut kept_orcid: HashMap<usize, (Uuid, String)> = HashMap::new();
    // Entries that are one of the authors this ingester gave under the name,
    // though not which: settled after the entries that are certain.
    let mut unsure: Vec<usize> = Vec::new();
    // What another ingester lists says nothing about this one's entries.
    let own: Vec<PaperAuthorEdge> = edges
        .iter()
        .filter(|e| e.written_by.is_none() || e.written_by == Some(writer))
        .cloned()
        .collect();
    for (i, a) in authors.iter().enumerate() {
        if explicit.contains_key(&i) || orcids[i].is_some() || a.is_placeholder() {
            continue;
        }
        let identity = name_identity(&a.name);
        // An explicit attachment is the word of the ingester that made it:
        // kept only for that ingester (the edge's ingest-written marker names
        // it). Anyone else's name-only re-ingest takes the name path, as
        // without it, and reports the earlier agent in `also_at_position`.
        // Not "or the agent's identity matches the name": an agent sets its
        // own display name and ORCID, so neither vouches for it, and the one
        // identity a name does fix (the key it derives) is the name path's
        // own node, which the fallback attaches anyway. Nor is an operator
        // replacement adopted for other ingesters: "this node's authorship
        // was retracted" says nothing trustworthy about who replaced it
        // (the name path below only declines to credit the removed node).
        let same_spelling = |e: &&PaperAuthorEdge| {
            e.explicit
                && e.author_name
                    .as_deref()
                    .is_some_and(|n| name_identity(n) == identity)
                && !this_call.contains(&e.agent_id)
        };
        // The author THIS ingester matched on an ORCID under this name,
        // unless another entry of this call is that author.
        let mine: Vec<(&PaperAuthorEdge, &String)> = edges
            .iter()
            .filter(|e| {
                e.written_by == Some(writer)
                    && e.orcid_spelling
                        .as_deref()
                        .is_some_and(|n| name_identity(n) == identity)
                    && !this_call.contains(&e.agent_id)
            })
            .filter_map(|e| Some((e, e.orcid.as_ref()?)))
            .filter(|(_, orcid)| !orcids.iter().flatten().any(|o| o == *orcid))
            .collect();
        let (sole, no_new_author) = if own
            .iter()
            .any(|e| e.written_by == Some(writer) && given_under(e, &identity))
        {
            let doc = Document {
                scope,
                edges: &own,
                removed: &HashSet::new(),
            };
            let by_name = listed_by_name(conn, viewer, &doc, &a.name).await?.is_some();
            let used = NameUse::of(authors, &named, &own, writer, &a.name, by_name);
            (used.sole(), used.no_new_author())
        } else {
            (false, false)
        };
        // Kept only while `sole`: with several of the name, no spelling, not
        // even the exact one, says which is meant.
        let found = edges
            .iter()
            .filter(same_spelling)
            .find(|e| sole && e.written_by == Some(writer) && !taken.contains(&e.agent_id));
        if let Some(e) = found {
            taken.insert(e.agent_id);
            kept.insert(i, e.agent_id);
        } else {
            let mut others: Vec<Uuid> = edges
                .iter()
                .filter(same_spelling)
                .filter(|e| e.written_by == Some(writer) || named_to_caller.contains(&e.agent_id))
                .map(|e| e.agent_id)
                .collect();
            match mine.first() {
                Some((e, orcid)) if sole => {
                    taken.insert(e.agent_id);
                    kept_orcid.insert(i, (e.agent_id, (*orcid).clone()));
                }
                _ => {
                    others.extend(mine.iter().map(|(e, _)| e.agent_id));
                    if no_new_author {
                        unsure.push(i);
                    }
                }
            }
            if !others.is_empty() {
                declined.insert(i, others);
            }
        }
    }
    // An unsure entry stands for the author at its position, or else for the
    // first one no other entry is: listed as it is, given nothing new.
    let mut kept_unsure: HashMap<usize, Uuid> = HashMap::new();
    if !unsure.is_empty() {
        taken.extend(&this_call);
        // Those at an author's own position first, so none takes another's.
        for at_position in [true, false] {
            for &i in &unsure {
                if kept_unsure.contains_key(&i) {
                    continue;
                }
                let identity = name_identity(&authors[i].name);
                let author = own
                    .iter()
                    .filter(|e| e.written_by == Some(writer) && given_under(e, &identity))
                    .filter(|e| !taken.contains(&e.agent_id))
                    .filter(|e| !at_position || e.position == i64::try_from(i).ok())
                    .min_by_key(|e| (e.position.unwrap_or(i64::MAX), e.agent_id));
                if let Some(e) = author {
                    taken.insert(e.agent_id);
                    kept_unsure.insert(i, e.agent_id);
                }
            }
        }
    }
    let kept_ids: Vec<Uuid> = kept.values().copied().collect();
    let shown: Vec<Uuid> = kept.values().chain(kept_unsure.values()).copied().collect();
    let kept_how = attributions(conn, writer, &shown).await?;
    // How each author an unsure entry shows was given: `(attribution, who
    // named it while pending)`, reported only.
    let unsure_how: HashMap<Uuid, (&'static str, Option<Uuid>)> = own
        .iter()
        .filter(|e| e.written_by == Some(writer))
        .filter_map(|e| {
            let how = *kept_how.get(&e.agent_id)?;
            if e.orcid.is_some() {
                return Some((e.agent_id, (ATTRIBUTION_ORCID, None)));
            }
            let (how, _, by) = effective_attribution(how, Some(e), writer);
            Some((e.agent_id, (how, by)))
        })
        .collect();
    let kept_nodes: HashMap<Uuid, AuthorNode> = AgentLookupRepository::author_nodes(
        conn,
        &kept_ids[..kept_ids
            .len()
            .min(usize::try_from(epigraph_db::agent_lookup::CANDIDATE_POOL).unwrap_or(200))],
    )
    .await
    .map_err(internal_error)?
    .into_iter()
    .map(|n| (n.id, n))
    .collect();

    // Migration 148: a document never names a system identity as its author.
    // The legacy public-constant key is refused before the lookup (so it is
    // never adopted, and never re-minted after a rotation), and an author that
    // resolves to a REGISTERED system agent under any other key is skipped
    // after it. One registry read per document, and none without authors.
    let registered_system_agents = if authors.is_empty() {
        Vec::new()
    } else {
        epigraph_db::SystemAgentRepository::registered_agent_ids(conn)
            .await
            .map_err(internal_error)?
    };
    // Every other author's node, matched on ORCID or known by name only.
    let to_find: Vec<(usize, Identity, &str)> = authors
        .iter()
        .enumerate()
        .filter(|(i, a)| {
            !explicit.contains_key(i)
                && !kept.contains_key(i)
                && !kept_orcid.contains_key(i)
                && !kept_unsure.contains_key(i)
                && !a.is_placeholder()
                && (orcids[*i].is_some()
                    || !epigraph_db::is_reserved_author_key(&name_key(&a.name)))
        })
        .map(|(i, a)| {
            (
                i,
                Identity::of(&a.name, orcids[i].as_deref()),
                a.name.as_str(),
            )
        })
        .collect();
    let doc = Document {
        scope,
        edges: &edges,
        removed: &removed_here,
    };
    let mut nodes = find_or_create(conn, viewer, &doc, &to_find).await?;
    for (i, (id, _)) in &kept_orcid {
        nodes.insert(
            *i,
            (
                Found::Node {
                    id: *id,
                    record: true,
                },
                false,
            ),
        );
    }
    for (i, id) in &kept_unsure {
        nodes.insert(*i, (Found::Unproven(*id), false));
    }
    let mut out = Vec::new();
    for (idx, author) in authors.iter().enumerate() {
        // Empty or placeholder name: no agent, no `authored` edge. Same original
        // `idx` the planner skipped, so the walk's author map stays aligned.
        // (An `agent_id` on a placeholder was refused above.)
        if author.is_placeholder() {
            if !author.name.trim().is_empty() {
                tracing::warn!(
                    paper = %paper_title,
                    name = %author.name,
                    author_index = idx,
                    "{tool_name}: dropping placeholder author name"
                );
            }
            continue;
        }
        let given = explicit
            .get(&idx)
            .map(|e| {
                (
                    e.node.id,
                    e.node.display_name.clone(),
                    e.attribution,
                    "attached_given",
                )
            })
            .or_else(|| {
                let id = *kept.get(&idx)?;
                let how = kept_how.get(&id).copied().unwrap_or(ATTRIBUTION_PENDING);
                let name = kept_nodes.get(&id).and_then(|n| n.display_name.clone());
                Some((id, name, how, "kept_attached"))
            });
        if let Some((id, display_name, how, action)) = given {
            let own = edges
                .iter()
                .find(|e| e.agent_id == id && e.written_by == Some(writer));
            let (attribution, asserts, pending_by) = effective_attribution(how, own, writer);
            out.push(ResolvedAuthor {
                idx,
                agent_id: id,
                asserts,
                explicit: true,
                pending: attribution == ATTRIBUTION_PENDING,
                credited: true,
                record: None,
                report: IngestAuthorReport {
                    agent_id: id.to_string(),
                    name: author.name.clone(),
                    position: idx,
                    orcid: None,
                    status: "explicit",
                    action,
                    attribution,
                    asserts_claims: asserts,
                    pending_ingested_by: pending_by.map(|u| u.to_string()),
                    display_name,
                    stored_name: None,
                    replaced: replaced.remove(&idx),
                    also_at_position: Vec::new(),
                    candidates: Vec::new(),
                    candidates_truncated: false,
                },
            });
            continue;
        }
        // Not looked up above: only a name that derives a reserved key.
        let Some(&(found, created)) = nodes.get(&idx) else {
            tracing::warn!(
                target: "ingest.authors",
                author_index = idx,
                "skipping an author whose name derives a system agent's legacy key: a document \
                 cannot name a system identity as its author (migration 148)"
            );
            continue;
        };
        let agent_uuid = found.id();
        if registered_system_agents.contains(&agent_uuid) {
            tracing::warn!(
                target: "ingest.authors",
                author_index = idx,
                "skipping an author that resolves to a registered system agent: a document \
                 cannot name a system identity as its author (migration 148)"
            );
            continue;
        }
        let orcid = orcids[idx]
            .clone()
            .or_else(|| kept_orcid.get(&idx).map(|(_, o)| o.clone()));
        // A name-derived node an operator removed from this paper (its
        // authorship retracted, none in force) is not credited again: the
        // walk's create-if-absent finds the retracted row and writes no
        // `authored` edge, and this author writes no `asserts`, not even onto
        // a claim new in this ingest. Fail-safe by construction: a retraction
        // can only withhold credit here, never give it. Nor does a listed
        // node get any that is not shown to be the ingest's own, or that is
        // one of several the entry may mean.
        let asserts = matches!(found, Found::Node { .. });
        let action = match (found, orcid.is_some()) {
            (Found::Removed(_), false) => "retracted_name_key",
            (Found::Removed(_), true) => "retracted_orcid",
            (Found::Unproven(_), _) if kept_unsure.contains_key(&idx) => "kept_ambiguous",
            (Found::Unproven(_), _) => "kept_unverified",
            (Found::Node { .. }, true) if kept_orcid.contains_key(&idx) => "kept_orcid",
            (Found::Node { .. }, true) if created => "created_orcid",
            (Found::Node { .. }, true) => "reused_orcid",
            (Found::Node { .. }, false) if created => "created_name_key",
            (Found::Node { .. }, false) => "reused_name_key",
        };
        let (attribution, pending_by) = if orcid.is_some() {
            (ATTRIBUTION_ORCID, None)
        } else {
            kept_unsure
                .get(&idx)
                .and_then(|id| unsure_how.get(id).copied())
                .unwrap_or((ATTRIBUTION_NAME_DERIVED, None))
        };
        // The report is filled in below, once the whole list is resolved:
        // one candidates statement per document, not one per author.
        out.push(ResolvedAuthor {
            idx,
            agent_id: agent_uuid,
            asserts,
            explicit: false,
            pending: false,
            credited: !matches!(found, Found::Unproven(_)),
            record: matches!(found, Found::Node { record: true, .. })
                .then(|| Identity::of(&author.name, orcid.as_deref()).record(&author.name)),
            report: IngestAuthorReport {
                agent_id: agent_uuid.to_string(),
                name: author.name.clone(),
                position: idx,
                status: if created { "created" } else { "matched" },
                action,
                attribution,
                orcid,
                asserts_claims: asserts,
                pending_ingested_by: pending_by.map(|u| u.to_string()),
                display_name: None,
                stored_name: None,
                replaced: replaced.remove(&idx),
                also_at_position: Vec::new(),
                candidates: Vec::new(),
                candidates_truncated: false,
            },
        });
    }
    // An author named by agent_id or ORCID that another entry also resolves
    // to would share one `authored` edge with it: refuse. Two NAME-path
    // entries with one name (one node) are not refused: they always ingested,
    // one edge, as before.
    let mut any_entry: HashMap<Uuid, usize> = HashMap::new();
    let mut named_entry: HashMap<Uuid, usize> = HashMap::new();
    for r in &out {
        let named = r.explicit || r.report.orcid.is_some();
        let clash = if named {
            any_entry.get(&r.agent_id)
        } else {
            named_entry.get(&r.agent_id)
        };
        if let Some(&first) = clash {
            return Err(two_entries_one_agent(first, r.idx));
        }
        any_entry.entry(r.agent_id).or_insert(r.idx);
        if named {
            named_entry.entry(r.agent_id).or_insert(r.idx);
        }
    }
    // Whoever else the document already lists at an author's position, and
    // any earlier explicit attachment by this spelling that was not kept.
    for r in &mut out {
        let pos = i64::try_from(r.idx).ok();
        // Each agent once: every ingest principal keeps a row of its own, so
        // one author can sit at a position several times.
        let mut also: Vec<Uuid> = Vec::new();
        let at_position = edges
            .iter()
            .filter(|e| e.position == pos)
            .map(|e| e.agent_id);
        for id in at_position.chain(declined.get(&r.idx).into_iter().flatten().copied()) {
            if id != r.agent_id && !also.contains(&id) {
                also.push(id);
            }
        }
        r.report.also_at_position = also.iter().map(Uuid::to_string).collect();
    }
    // The ORCID decided; a node that carries another name is reported, never
    // renamed and never a refusal. Read as this session may see it.
    let reused: Vec<Uuid> = out
        .iter()
        .filter(|r| r.report.orcid.is_some() && r.report.status == "matched")
        .map(|r| r.agent_id)
        .collect();
    let stored = AgentDisclosureRepository::names(conn, &reused)
        .await
        .map_err(internal_error)?;
    for r in out.iter_mut().filter(|r| reused.contains(&r.agent_id)) {
        r.report.stored_name = stored
            .get(&r.agent_id)
            .cloned()
            .flatten()
            .filter(|name| name_identity(name) != name_identity(&r.report.name));
    }
    // Other agents with each name-derived author's (folded) name: listed,
    // never chosen. An author named by agent_id or ORCID has no candidates.
    let pending: Vec<usize> = out
        .iter()
        .enumerate()
        .filter(|(_, r)| r.report.status != "explicit" && r.report.orcid.is_none())
        .map(|(i, _)| i)
        .collect();
    if !pending.is_empty() {
        let names: Vec<String> = pending
            .iter()
            .map(|&i| out[i].report.name.clone())
            .collect();
        let attached: Vec<Uuid> = pending.iter().map(|&i| out[i].agent_id).collect();
        let found = AgentLookupRepository::exact_name_candidates(
            conn,
            &names,
            &attached,
            i64::try_from(AUTHOR_CANDIDATE_LIMIT).unwrap_or(10),
        )
        .await
        .map_err(internal_error)?;
        for (&i, (matches, total)) in pending.iter().zip(found) {
            if matches.is_empty() {
                continue;
            }
            let report = &mut out[i].report;
            report.status = "ambiguous";
            report.candidates_truncated =
                usize::try_from(total).map_or(true, |t| t > matches.len());
            report.candidates = matches
                .into_iter()
                .map(|m| AuthorCandidate {
                    agent_id: m.agent_id.to_string(),
                    display_name: m.display_name,
                    tier: m.tier,
                    created_at: m.created_at,
                })
                .collect();
        }
    }
    Ok(out)
}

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
//!   "exists" is "visible to the caller".
//! * `agent_id` absent: the author is the node `did_key_for_author(None,
//!   name)` derives (reused, or created), as before, for a PUBLIC ingest. A
//!   `team` or `private` ingest's author is its owning group's own node for
//!   that name instead (migration 405, [`author_scope`]): read by the group's
//!   members only, one per name per group, never the public node. The walk never attaches
//!   the author to another agent that merely shares the name: a name
//!   collision would otherwise put every `asserts` edge of a stranger's paper
//!   on a real person's node. Those agents are reported as `candidates`
//!   (`status: "ambiguous"`), with two exceptions, both read from THIS
//!   document's own author edges.
//!   (1) The document already credits, by the name path, an author node with
//!   exactly this (folded) name in the ingest's scope, under another key (an
//!   accent, hyphen or initial's period spelled differently derives another
//!   key, and nodes from older ingests hold other keys): that node is the
//!   author (`action: "reused_document_author"`), not a duplicate of it
//!   (backlog def105f5, [`document_name_authors`]). A copy of the document in
//!   another scope is another `papers` row and is not consulted.
//!   (2) A re-ingest of a document whose author THIS ingester attached by
//!   `agent_id` earlier: the name-only entry with that same spelling keeps
//!   the explicit author (`action: "kept_attached"`) instead of adding the
//!   name-derived node beside it. Another ingester's attachment, pending or not, is that
//!   ingester's word and is not kept for the next one: the next one's name
//!   path runs and the earlier agent is reported in `also_at_position`.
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
//! (the node its name path resolves to on this document, attached by the name
//! path; a [`document_name_authors`] node included), the walk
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

use std::collections::{HashMap, HashSet};

use uuid::Uuid;

use super::{AuthorCandidate, IngestAuthorReport, ReplacedAuthor};
use crate::errors::{internal_error, invalid_params, ServiceError};
use epigraph_db::visibility::Viewer;
use epigraph_db::{
    AgentLookupRepository, AgentRepository, AuthorNode, DbError, PaperAuthorEdge, PaperRepository,
    SpeaksFor,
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

/// The key the name path derives for `name`.
fn name_key(name: &str) -> [u8; 32] {
    epigraph_crypto::did_key::did_key_for_author(None, name).1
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

/// The name path's node for `key` ON THIS PAPER, in `scope`: [`name_node`],
/// except that a team or private ingest keeps the PUBLIC node of the name
/// when this paper already credits it by the name path (`edges`, not
/// explicit). That is what a non-public ingest from before migration 405
/// left (the walk had no group node then). Re-crediting it discloses nothing
/// new (the credit exists, and its edge onto the group's paper is the
/// group's since 246), while the group's own node beside it would list the
/// author twice at one position. So does a public node an operator
/// replacement removed from this paper (`removed`): the name path then
/// declines to credit it, as before, instead of crediting a new group node.
async fn paper_name_node(
    conn: &mut sqlx::PgConnection,
    scope: Option<Uuid>,
    key: &[u8; 32],
    edges: &[PaperAuthorEdge],
    removed: &HashSet<Uuid>,
) -> Result<Option<Uuid>, ServiceError> {
    if scope.is_some() && (!removed.is_empty() || edges.iter().any(|e| !e.explicit)) {
        if let Some(public) = name_node(&mut *conn, None, key).await? {
            if removed.contains(&public)
                || edges.iter().any(|e| e.agent_id == public && !e.explicit)
            {
                return Ok(Some(public));
            }
        }
    }
    name_node(conn, scope, key).await
}

/// For each entry of `authors` (by index), the author nodes THIS paper already
/// credits by the name path, or an operator replacement removed from it
/// (`removed`), whose name is exactly the entry's (folded) and that live in
/// `scope` (backlog def105f5). Empty for a placeholder.
///
/// Only an in-force edge the document walk itself wrote by name counts
/// (ingest-written marker, neither explicit nor pending): an explicit
/// attachment is the word of the ingester that made it (module doc), and an
/// unmarked edge says nothing trustworthy. And only a node whose name is the
/// one its key derives from, so neither a chosen nor a changed
/// `display_name` makes a node somebody's author here. `elsewhere` names agents another
/// entry of this call already is; they are never a second entry's author.
async fn document_name_authors(
    conn: &mut sqlx::PgConnection,
    scope: Option<Uuid>,
    authors: &[AuthorEntry],
    edges: &[PaperAuthorEdge],
    removed: &HashSet<Uuid>,
    elsewhere: &HashSet<Uuid>,
) -> Result<Vec<Vec<Uuid>>, ServiceError> {
    let mut among: Vec<Uuid> = edges
        .iter()
        .filter(|e| !e.explicit && !e.pending && e.written_by.is_some())
        .map(|e| e.agent_id)
        .chain(removed.iter().copied())
        .filter(|id| !elsewhere.contains(id))
        .collect();
    among.sort_unstable();
    among.dedup();
    let names: Vec<String> = authors
        .iter()
        .map(|a| {
            if a.is_placeholder() {
                String::new()
            } else {
                a.name.clone()
            }
        })
        .collect();
    let mut named = AgentLookupRepository::author_nodes_named_among(conn, &names, &among, scope)
        .await
        .map_err(internal_error)?;
    // Two entries whose names fold alike but derive different keys are two
    // authors: one node is the author of one of them only. It is the entry's
    // whose own key it holds, else the one at its position, else the first.
    for id in among {
        let claimants: Vec<usize> = (0..named.len())
            .filter(|&i| named[i].contains(&id))
            .collect();
        let Some(&first) = claimants.first() else {
            continue;
        };
        let keys: Vec<[u8; 32]> = authors.iter().map(|a| name_key(&a.name)).collect();
        if claimants.iter().all(|&i| keys[i] == keys[first]) {
            continue;
        }
        let mut owner = None;
        for &i in &claimants {
            if paper_name_node(&mut *conn, scope, &keys[i], edges, removed).await? == Some(id) {
                owner = Some(i);
                break;
            }
        }
        let owner = owner
            .or_else(|| {
                claimants.iter().copied().find(|&i| {
                    edges
                        .iter()
                        .any(|e| e.agent_id == id && e.position == i64::try_from(i).ok())
                })
            })
            .unwrap_or(first);
        for i in claimants {
            if keys[i] != keys[owner] {
                named[i].retain(|n| *n != id);
            }
        }
    }
    Ok(named)
}

/// Which of `named` ([`document_name_authors`] of the entry at `idx`) is that
/// entry's author: the one the paper lists at the entry's position, else the
/// only one in force. Several in force and none at the position is a guess
/// between two people of one name: `None`. With none in force, one a
/// replacement removed, so that the name path declines to credit it again.
fn pick_document_author(idx: usize, named: &[Uuid], edges: &[PaperAuthorEdge]) -> Option<Uuid> {
    let position = i64::try_from(idx).ok();
    let in_force: Vec<Uuid> = named
        .iter()
        .copied()
        .filter(|id| edges.iter().any(|e| e.agent_id == *id && !e.explicit))
        .collect();
    let at_position = in_force.iter().copied().find(|id| {
        edges
            .iter()
            .any(|e| e.agent_id == *id && !e.explicit && e.position == position)
    });
    match (at_position, in_force.as_slice()) {
        (Some(id), _) => Some(id),
        (None, [only]) => Some(*only),
        (None, []) => named.first().copied(),
        (None, _) => None,
    }
}

/// The name path's EXISTING author for the entry at `idx` on this paper, and
/// whether it is one [`pick_document_author`] chose: the name's own node when
/// the paper credits it by name (or a replacement removed it), else the
/// paper's author of that name, else the name's own node from elsewhere.
/// `None`: there is none, and the name path creates the name's node.
async fn existing_name_author(
    conn: &mut sqlx::PgConnection,
    scope: Option<Uuid>,
    key: &[u8; 32],
    idx: usize,
    named: &[Uuid],
    edges: &[PaperAuthorEdge],
    removed: &HashSet<Uuid>,
) -> Result<Option<(Uuid, bool)>, ServiceError> {
    let own = paper_name_node(conn, scope, key, edges, removed).await?;
    let on_paper = own.is_some_and(|id| {
        removed.contains(&id) || edges.iter().any(|e| e.agent_id == id && !e.explicit)
    });
    if !on_paper {
        if let Some(id) = pick_document_author(idx, named, edges) {
            return Ok(Some((id, true)));
        }
    }
    Ok(own.map(|id| (id, false)))
}

/// The name path's node for the name whose key is `key`, in `scope`
/// ([`author_scope`]), when one exists that the session on `conn` reads.
async fn name_node(
    conn: &mut sqlx::PgConnection,
    scope: Option<Uuid>,
    key: &[u8; 32],
) -> Result<Option<Uuid>, ServiceError> {
    match scope {
        None => Ok(AgentRepository::get_by_public_key(&mut *conn, key)
            .await
            .map_err(internal_error)?
            .map(|a| a.id.into())),
        Some(group) => AgentRepository::group_author_id_conn(conn, group, key)
            .await
            .map_err(internal_error),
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
    let given: Vec<(usize, Uuid)> = ids
        .iter()
        .enumerate()
        .filter_map(|(i, id)| id.map(|id| (i, id)))
        .collect();
    if given.is_empty() {
        return Ok(HashMap::new());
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
        .filter(|(i, a)| ids[*i].is_none() && !a.is_placeholder())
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
        if let Some((j, _)) = name_path_keys
            .iter()
            .find(|(_, k)| k.as_slice() == node.public_key.as_slice())
        {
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

/// For each explicit author, retract THIS entry's own name-derived node from
/// `paper_id` when an earlier name-path ingest attached it (module doc), and
/// return what was retracted by author index. Run on the walk's transaction,
/// and on the preflight's (rolled back) so a refusal reaches the queued
/// caller. `edges` is [`PaperRepository::author_edges_conn`] of the paper.
async fn retract_replaced_name_nodes(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    scope: Option<Uuid>,
    paper_id: Uuid,
    authors: &[AuthorEntry],
    explicit: &HashMap<usize, ExplicitAuthor>,
    edges: &[PaperAuthorEdge],
) -> Result<HashMap<usize, ReplacedAuthor>, ServiceError> {
    let mut out = HashMap::new();
    if explicit.is_empty() || edges.is_empty() {
        return Ok(out);
    }
    // A node another name-path entry of THIS document resolves to stays.
    let name_path_keys: HashSet<[u8; 32]> = authors
        .iter()
        .enumerate()
        .filter(|(i, a)| !explicit.contains_key(i) && !a.is_placeholder())
        .map(|(_, a)| name_key(&a.name))
        .collect();
    let chosen_ids: HashSet<Uuid> = explicit.values().map(|e| e.node.id).collect();
    let nobody = HashSet::new();
    let named =
        document_name_authors(&mut *conn, scope, authors, edges, &nobody, &chosen_ids).await?;
    let mut order: Vec<&usize> = explicit.keys().collect();
    order.sort_unstable();
    for &i in order {
        let chosen = explicit[&i].node.id;
        let key = name_key(&authors[i].name);
        if name_path_keys.contains(&key) {
            continue;
        }
        let Some((node_id, _)) =
            existing_name_author(&mut *conn, scope, &key, i, &named[i], edges, &nobody).await?
        else {
            continue;
        };
        // Nor is a node a name-path entry of this document may resolve to
        // under another key.
        if named
            .iter()
            .enumerate()
            .any(|(j, ids)| !explicit.contains_key(&j) && ids.contains(&node_id))
        {
            continue;
        }
        // Only a node the NAME path attached: an explicit attachment of the
        // same agent is someone's deliberate choice and is never undone here.
        let attached_by_name = edges.iter().any(|e| e.agent_id == node_id && !e.explicit);
        if node_id == chosen || !attached_by_name {
            continue;
        }
        let (authored, asserts) =
            match PaperRepository::retract_author_conn(&mut *conn, viewer, paper_id, node_id).await
            {
                Ok(n) => n,
                Err(DbError::WriteRefused { .. }) => {
                    return Err(invalid_params(format!(
                        "source.authors[{i}].agent_id {chosen}: this document already lists \
                         {node_id}, the name-derived author for {:?}, and the agent_id would \
                         REPLACE it (retract its authored edge and its asserts edges on this \
                         document), not add a second author beside it. Those edges are \
                         administrative (an agent's edges belong to no writer), so this \
                         session cannot retract them, and nothing was written. To replace \
                         it, run this ingest through the operator ingest-document CLI (it \
                         runs on the maintenance connection); or omit agent_id to keep the \
                         name-derived author",
                        authors[i].name
                    )));
                }
                Err(e) => return Err(internal_error(e)),
            };
        out.insert(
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
/// transaction it opens and rolls back: [`check_explicit_author_ids`], and,
/// when the document's `papers` row already exists, the replacement
/// [`resolve_document_authors`] will make, so an author whose name-derived
/// node this caller cannot retract is refused before anything is queued.
pub async fn preflight_document_authors(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    scope: Option<Uuid>,
    authors: &[AuthorEntry],
    writer: Uuid,
    paper_id: Option<Uuid>,
) -> Result<(), ServiceError> {
    let explicit = check_explicit_author_ids(conn, authors, writer).await?;
    if let (Some(paper_id), false) = (paper_id, explicit.is_empty()) {
        let edges = PaperRepository::author_edges_conn(conn, viewer, paper_id)
            .await
            .map_err(internal_error)?;
        retract_replaced_name_nodes(conn, viewer, scope, paper_id, authors, &explicit, &edges)
            .await?;
    }
    Ok(())
}

/// Resolve every author of a document to the agent its edges come from, on
/// the walk's transaction (module doc). Placeholder names and authors that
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
    let explicit = check_explicit_author_ids(conn, authors, writer).await?;
    // The document's authors as earlier ingests left them.
    let edges = if authors.is_empty() {
        Vec::new()
    } else {
        PaperRepository::author_edges_conn(conn, viewer, paper_id)
            .await
            .map_err(internal_error)?
    };
    let mut replaced =
        retract_replaced_name_nodes(conn, viewer, scope, paper_id, authors, &explicit, &edges)
            .await?;
    let retracted: HashSet<Uuid> = replaced
        .values()
        .filter_map(|r| r.agent_id.parse().ok())
        .collect();
    let edges: Vec<PaperAuthorEdge> = edges
        .into_iter()
        .filter(|e| !retracted.contains(&e.agent_id))
        .collect();
    // An explicit attachment an earlier ingest made, by the spelling it was
    // made for: a name-only entry with that spelling keeps it. Each earlier
    // edge is kept by at most one entry (the one at its position first), and
    // never when this call names that agent explicitly itself: a re-run of the
    // same extraction must resolve exactly as the first run did.
    let this_call: HashSet<Uuid> = explicit.values().map(|e| e.node.id).collect();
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
    let mut declined: HashMap<usize, Vec<Uuid>> = HashMap::new();
    for (i, a) in authors.iter().enumerate() {
        if explicit.contains_key(&i) || a.is_placeholder() {
            continue;
        }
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
                && e.author_name.as_deref() == Some(a.name.as_str())
                && !this_call.contains(&e.agent_id)
        };
        let mut found: Vec<&PaperAuthorEdge> = edges
            .iter()
            .filter(same_spelling)
            .filter(|e| e.written_by == Some(writer) && !taken.contains(&e.agent_id))
            .collect();
        found.sort_by_key(|e| e.position != i64::try_from(i).ok());
        if let Some(e) = found.first() {
            taken.insert(e.agent_id);
            kept.insert(i, e.agent_id);
        } else {
            let others: Vec<Uuid> = edges
                .iter()
                .filter(same_spelling)
                .filter(|e| e.written_by == Some(writer) || named_to_caller.contains(&e.agent_id))
                .map(|e| e.agent_id)
                .collect();
            if !others.is_empty() {
                declined.insert(i, others);
            }
        }
    }
    let kept_ids: Vec<Uuid> = kept.values().copied().collect();
    let kept_how = attributions(conn, writer, &kept_ids).await?;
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
    // The paper's own name-path authors, by each entry's name: reused rather
    // than duplicated. Never one this call already attaches to another entry.
    let elsewhere: HashSet<Uuid> = this_call.iter().chain(&taken).copied().collect();
    let named =
        document_name_authors(conn, scope, authors, &edges, &removed_here, &elsewhere).await?;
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
                report: IngestAuthorReport {
                    agent_id: id.to_string(),
                    name: author.name.clone(),
                    position: idx,
                    status: "explicit",
                    action,
                    attribution,
                    asserts_claims: asserts,
                    pending_ingested_by: pending_by.map(|u| u.to_string()),
                    display_name,
                    replaced: replaced.remove(&idx),
                    also_at_position: Vec::new(),
                    candidates: Vec::new(),
                    candidates_truncated: false,
                },
            });
            continue;
        }
        let pub_key_bytes = name_key(&author.name);
        if epigraph_db::is_reserved_author_key(&pub_key_bytes) {
            tracing::warn!(
                target: "ingest.authors",
                author_index = idx,
                "skipping an author whose name derives a system agent's legacy key: a document \
                 cannot name a system identity as its author (migration 148)"
            );
            continue;
        }
        let mut from_document = false;
        let (agent_uuid, existed): (Uuid, bool) = if let Some((id, reused)) = existing_name_author(
            &mut *conn,
            scope,
            &pub_key_bytes,
            idx,
            &named[idx],
            &edges,
            &removed_here,
        )
        .await?
        {
            from_document = reused;
            if registered_system_agents.contains(&id) {
                tracing::warn!(
                    target: "ingest.authors",
                    author_index = idx,
                    "skipping an author that resolves to a registered system agent: a document \
                     cannot name a system identity as its author (migration 148)"
                );
                continue;
            }
            (id, true)
        } else if let Some(group) = scope {
            // A team or private ingest's author: the group's own node, read
            // by its members only (migration 405, [`author_scope`]).
            let id = AgentRepository::create_group_author_conn(
                conn,
                group,
                &pub_key_bytes,
                &author.name,
            )
            .await
            .map_err(internal_error)?;
            (id, false)
        } else {
            let author_agent = epigraph_core::Agent::new(pub_key_bytes, Some(author.name.clone()));
            // The name-derived key's private half is computable from the name:
            // the node is an identifier, never a signer (backlog bfc2eff8).
            let created = AgentRepository::create_seed_derived_conn(conn, &author_agent)
                .await
                .map_err(internal_error)?;
            (created.id.into(), false)
        };
        // A name-derived node an operator removed from this paper (its
        // authorship retracted, none in force) is not credited again: the
        // walk's create-if-absent finds the retracted row and writes no
        // `authored` edge, and this author writes no `asserts`, not even onto
        // a claim new in this ingest. Fail-safe by construction: a retraction
        // can only withhold credit here, never give it.
        let removed = removed_here.contains(&agent_uuid);
        // The report is filled in below, once the whole list is resolved:
        // one candidates statement per document, not one per author.
        out.push(ResolvedAuthor {
            idx,
            agent_id: agent_uuid,
            asserts: !removed,
            explicit: false,
            pending: false,
            report: IngestAuthorReport {
                agent_id: agent_uuid.to_string(),
                name: author.name.clone(),
                position: idx,
                status: if existed { "matched" } else { "created" },
                action: if removed {
                    "retracted_name_key"
                } else if from_document {
                    "reused_document_author"
                } else if existed {
                    "reused_name_key"
                } else {
                    "created_name_key"
                },
                attribution: ATTRIBUTION_NAME_DERIVED,
                asserts_claims: !removed,
                pending_ingested_by: None,
                display_name: None,
                replaced: None,
                also_at_position: Vec::new(),
                candidates: Vec::new(),
                candidates_truncated: false,
            },
        });
    }
    // An explicit author that another entry also resolves to would share one
    // `authored` edge with it: refuse. Two NAME-path entries with one name
    // (one node) are not refused: they always ingested, one edge, as before.
    let mut any_entry: HashMap<Uuid, usize> = HashMap::new();
    let mut explicit_entry: HashMap<Uuid, usize> = HashMap::new();
    for r in &out {
        let clash = if r.explicit {
            any_entry.get(&r.agent_id)
        } else {
            explicit_entry.get(&r.agent_id)
        };
        if let Some(&first) = clash {
            return Err(invalid_params(format!(
                "source.authors[{first}] and source.authors[{}] both resolve to agent {}: two \
                 authors cannot be one agent. Give one of them its own agent_id, or drop one",
                r.idx, r.agent_id
            )));
        }
        any_entry.entry(r.agent_id).or_insert(r.idx);
        if r.explicit {
            explicit_entry.entry(r.agent_id).or_insert(r.idx);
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
    // Other agents with each name-derived author's (folded) name: listed,
    // never chosen. An explicit author has no candidates.
    let pending: Vec<usize> = out
        .iter()
        .enumerate()
        .filter(|(_, r)| r.report.status != "explicit")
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

#[cfg(test)]
mod tests {
    use super::*;

    fn edge(agent: u128, position: i64, explicit: bool) -> PaperAuthorEdge {
        PaperAuthorEdge {
            edge_id: Uuid::from_u128(agent + 1000),
            agent_id: Uuid::from_u128(agent),
            position: Some(position),
            explicit,
            author_name: None,
            pending: false,
            ingested_by: None,
            written_by: Some(Uuid::from_u128(9)),
        }
    }

    fn ids(v: &[u128]) -> Vec<Uuid> {
        v.iter().copied().map(Uuid::from_u128).collect()
    }

    #[test]
    fn a_document_author_is_picked_by_position_then_only_when_it_is_the_only_one() {
        let edges = [edge(1, 0, false), edge(2, 3, false)];
        let pick = |idx, named: &[u128]| {
            pick_document_author(idx, &ids(named), &edges).map(|u| u.as_u128())
        };
        assert_eq!(pick(3, &[1, 2]), Some(2), "the one at the entry's position");
        assert_eq!(pick(5, &[1]), Some(1), "the only one, wherever it sits");
        assert_eq!(pick(5, &[1, 2]), None, "two homonyms, neither at position");
        assert_eq!(pick(0, &[]), None, "nobody of that name");
    }

    #[test]
    fn a_removed_author_is_picked_only_when_none_of_that_name_is_in_force() {
        let edges = [edge(1, 0, false), edge(4, 2, true)];
        let pick = |idx, named: &[u128]| {
            pick_document_author(idx, &ids(named), &edges).map(|u| u.as_u128())
        };
        assert_eq!(pick(1, &[1, 7]), Some(1), "in force wins over removed 7");
        assert_eq!(pick(1, &[7]), Some(7), "removed 7 is still that author");
        assert_eq!(
            pick(2, &[4, 1]),
            Some(1),
            "an explicit attachment is never a name-path author"
        );
    }
}

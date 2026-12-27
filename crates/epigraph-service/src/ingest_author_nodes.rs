//! Which author NODE an entry of `source.authors` is: the matching half of
//! the document ingest's authors (`super::authors` decides who may be
//! credited with what).
//!
//! # The rules
//!
//! * An entry with an ORCID is the one node the ingest recorded for that ORCID
//!   (`epigraph_db::AuthorRecord`), whatever the spelling; two ORCIDs are two
//!   nodes, whatever the names.
//! * An entry without one is known by name only, and a name is never matched
//!   across spellings ([`name_identity`]) nor onto a node known by ORCID.
//! * Either way the node is one the ingest itself created, by its own record.
//!   An agent it did not create is an author only when named by `agent_id`. A
//!   node older than the records counts only when its own history shows the
//!   ingest made it (`IngestAuthorRepository::created_by_ingest_conn`), which
//!   for a node from before the walk ran in one transaction it usually does
//!   not. Such a node is left as the author of a document that already lists
//!   it ([`Found::Unproven`]), so a re-ingest adds no second author, and is
//!   given nothing new; a new document of that name gets a second node.

use std::collections::{HashMap, HashSet};

use uuid::Uuid;

use crate::errors::{internal_error, ServiceError};
pub(super) use epigraph_crypto::did_key::author_name_identity as name_identity;
use epigraph_crypto::did_key::{
    author_name_key_is_exact as key_is_exact, did_key_for_author, group_author_key,
};
use epigraph_db::visibility::Viewer;
use epigraph_db::{
    AgentRepository, AuthorRecord, DbError, IngestAuthorRepository, PaperAuthorEdge,
};

/// The key the name path derives for `name`.
pub(super) fn name_key(name: &str) -> [u8; 32] {
    did_key_for_author(None, name).1
}

/// Whether a node that has the name `stored` is an author of `name`. The key it
/// holds does not say: [`name_key`] is one key for several names.
pub(super) fn same_name(stored: Option<&str>, name: &str) -> bool {
    stored.is_some_and(|s| name_identity(s) == name_identity(name))
}

/// Whether `id`, which holds [`name_key`] of `name`, is a node for that name:
/// by the name it has or, for one renamed since, by the name it was registered
/// under. A renamed node with no record of that name is nobody's match.
async fn holds_name(
    conn: &mut sqlx::PgConnection,
    id: Uuid,
    stored: Option<&str>,
    name: &str,
) -> Result<bool, ServiceError> {
    if same_name(stored, name) {
        return Ok(true);
    }
    if stored.is_some_and(|s| name_key(s) == name_key(name)) {
        return Ok(false);
    }
    let registered = IngestAuthorRepository::registered_name_conn(conn, id)
        .await
        .map_err(internal_error)?;
    Ok(same_name(registered.as_deref(), name))
}

/// How one entry's author is known.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum Identity {
    /// A canonical ORCID.
    Orcid(String),
    /// A name only, by its [`name_identity`].
    Name(String),
}

impl Identity {
    pub(super) fn of(name: &str, orcid: Option<&str>) -> Self {
        orcid.map_or_else(
            || Self::Name(name_identity(name)),
            |o| Self::Orcid(o.to_string()),
        )
    }

    /// The record the ingest writes on this author's `authored` edge.
    pub(super) fn record(&self, spelling: &str) -> AuthorRecord {
        match self {
            Self::Orcid(orcid) => AuthorRecord::Orcid {
                orcid: orcid.clone(),
                spelling: spelling.to_string(),
            },
            Self::Name(name) => AuthorRecord::Name { name: name.clone() },
        }
    }

    pub(super) fn lock_name(&self, scope: Option<Uuid>) -> String {
        match self {
            Self::Orcid(o) => {
                let scope = scope.map_or_else(|| "public".to_string(), |g| g.to_string());
                format!("{scope}:orcid:{o}")
            }
            Self::Name(n) => IngestAuthorRepository::name_lock(scope, n),
        }
    }
}

/// An author as a group keeps its own node for it, for a caller that gives a
/// group a node written elsewhere (`epigraph-operator scope-authors`): the key
/// the group's next ingest looks under first, and what already answers there.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GroupAuthor {
    identity: Identity,
    name: String,
}

impl GroupAuthor {
    /// The author known by the canonical `orcid`, else by `name`.
    #[must_use]
    pub fn new(name: &str, orcid: Option<&str>) -> Self {
        Self {
            identity: Identity::of(name, orcid),
            name: name.to_string(),
        }
    }

    /// The `scoped_name_key` of the group's node.
    #[must_use]
    pub fn key(&self) -> [u8; 32] {
        let orcid = match &self.identity {
            Identity::Orcid(orcid) => Some(orcid.as_str()),
            Identity::Name(_) => None,
        };
        group_author_key(orcid, &self.name)
    }

    /// The locks an ingest takes before it creates this author's node, in
    /// `group` and in public (`IngestAuthorRepository::lock_identities_conn`).
    #[must_use]
    pub fn locks(&self, group: Uuid) -> [String; 2] {
        [
            self.identity.lock_name(Some(group)),
            self.identity.lock_name(None),
        ]
    }

    /// `group`'s own node for this author, if it has one.
    ///
    /// # Errors
    /// The read fails.
    pub async fn node_in(
        &self,
        conn: &mut sqlx::PgConnection,
        group: Uuid,
    ) -> Result<Option<Uuid>, ServiceError> {
        group_node(conn, group, &self.identity, &self.name).await
    }
}

/// The node an entry already has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Found {
    /// Created by the ingest: credited. `record`: write its author record on
    /// this document's edge too.
    Node { id: Uuid, record: bool },
    /// This document lists it, and nothing shows the ingest created it, or
    /// that this entry is that author and not another of the name: it stays
    /// listed as it is, and is given nothing new.
    Unproven(Uuid),
    /// An operator removed it from this document: never credited there again.
    Removed(Uuid),
}

impl Found {
    pub(super) const fn id(self) -> Uuid {
        match self {
            Self::Node { id, .. } | Self::Unproven(id) | Self::Removed(id) => id,
        }
    }
}

/// The document as the lookups read it.
pub(super) struct Document<'a> {
    /// The scope its authors live in (`super::authors::author_scope`).
    pub scope: Option<Uuid>,
    /// Its authors as earlier ingests left them.
    pub edges: &'a [PaperAuthorEdge],
    /// The authors an operator replacement removed from it.
    pub removed: &'a HashSet<Uuid>,
}

impl Document<'_> {
    fn lists_by_name(&self, id: Uuid) -> bool {
        self.edges.iter().any(|e| e.agent_id == id && e.by_name())
    }
}

/// The nodes that carry `name` in the public scope: the recorded one, and the
/// one holding its key.
async fn public_name_nodes(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    name: &str,
) -> Result<(Option<Uuid>, Option<Uuid>), ServiceError> {
    let recorded = IngestAuthorRepository::by_name_conn(conn, viewer, &name_identity(name))
        .await
        .map_err(internal_error)?;
    let holder = IngestAuthorRepository::key_holder_conn(conn, None, &name_key(name))
        .await
        .map_err(internal_error)?
        .filter(|(id, _)| Some(*id) != recorded);
    let holder = match holder {
        Some((id, stored)) if holds_name(conn, id, stored.as_deref(), name).await? => Some(id),
        _ => None,
    };
    Ok((recorded, holder))
}

/// `group`'s own node for an author, if it has one.
async fn group_node(
    conn: &mut sqlx::PgConnection,
    group: Uuid,
    identity: &Identity,
    name: &str,
) -> Result<Option<Uuid>, ServiceError> {
    match identity {
        Identity::Orcid(orcid) => {
            AgentRepository::group_author_id_conn(conn, group, &group_author_key(Some(orcid), name))
                .await
        }
        Identity::Name(_) => IngestAuthorRepository::group_name_node_conn(conn, group, name).await,
    }
    .map_err(internal_error)
}

/// The node `identity` (spelled `name`) already has, as `doc` stands; `None`
/// when it needs a new one. Reads only.
pub(super) async fn find(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    doc: &Document<'_>,
    identity: &Identity,
    name: &str,
) -> Result<Option<Found>, ServiceError> {
    let credited = |id: Uuid, record: bool| {
        Some(if doc.removed.contains(&id) {
            Found::Removed(id)
        } else {
            Found::Node { id, record }
        })
    };
    if let Identity::Orcid(orcid) = identity {
        // The author this document already lists with this ORCID is the
        // entry's, whichever node another document's lookup would find: after
        // a merge is reverted the two are different nodes.
        if let Some(e) = doc
            .edges
            .iter()
            .find(|e| e.orcid.as_deref() == Some(orcid.as_str()))
        {
            return Ok(credited(e.agent_id, true));
        }
    }
    if let (Identity::Orcid(orcid), None) = (identity, doc.scope) {
        return Ok(IngestAuthorRepository::by_orcid_conn(conn, viewer, orcid)
            .await
            .map_err(internal_error)?
            .and_then(|id| credited(id, true)));
    }
    if matches!(identity, Identity::Name(_)) {
        // A team or private ingest's authors are its group's own nodes, but a
        // group's paper from before migration 405 lists the public node: kept
        // there (it discloses nothing new), never recorded.
        let public = doc.scope.is_none();
        if public || doc.edges.iter().any(PaperAuthorEdge::by_name) || !doc.removed.is_empty() {
            let (recorded, holder) = public_name_nodes(conn, viewer, name).await?;
            if let Some(id) = [recorded, holder]
                .into_iter()
                .flatten()
                .find(|id| doc.removed.contains(id))
            {
                return Ok(Some(Found::Removed(id)));
            }
            if let Some(id) = recorded.filter(|id| doc.lists_by_name(*id)) {
                return Ok(credited(id, public));
            }
            if let Some(id) = holder.filter(|id| public || doc.lists_by_name(*id)) {
                if IngestAuthorRepository::created_by_ingest_conn(conn, viewer, id)
                    .await
                    .map_err(internal_error)?
                {
                    return Ok(credited(id, public));
                }
                if doc.lists_by_name(id) {
                    return Ok(Some(Found::Unproven(id)));
                }
            }
            if let (true, Some(id)) = (public, recorded) {
                return Ok(credited(id, true));
            }
        }
    }
    match doc.scope {
        Some(group) => Ok(group_node(conn, group, identity, name)
            .await?
            .and_then(|id| credited(id, true))),
        None => Ok(None),
    }
}

/// A new node for `identity`, spelled `name`.
///
/// A group's is keyed inside the group. A public one's `public_key` is the
/// key derived from the name while that key tells the name apart and is free,
/// and otherwise the public half of a fresh keypair whose secret is dropped
/// here: every node is stored `seed-derived`, an identifier and never a signer
/// (backlog bfc2eff8), and the ingest finds it by its record, not by its key.
async fn create(
    conn: &mut sqlx::PgConnection,
    scope: Option<Uuid>,
    identity: &Identity,
    name: &str,
) -> Result<Uuid, ServiceError> {
    use sqlx::Acquire;
    if let Some(group) = scope {
        return match identity {
            Identity::Orcid(orcid) => {
                let key = group_author_key(Some(orcid), name);
                AgentRepository::create_group_author_conn(conn, group, &key, name).await
            }
            Identity::Name(_) => {
                IngestAuthorRepository::create_group_name_node_conn(conn, group, name).await
            }
        }
        .map_err(internal_error);
    }
    let by_name_key = matches!(identity, Identity::Name(_))
        && key_is_exact(name)
        && IngestAuthorRepository::key_holder_conn(conn, None, &name_key(name))
            .await
            .map_err(internal_error)?
            .is_none();
    if by_name_key {
        let mut sp = conn.begin().await.map_err(internal_error)?;
        let agent = epigraph_core::Agent::new(name_key(name), Some(name.to_string()));
        match AgentRepository::create_seed_derived_conn(&mut sp, &agent).await {
            Ok(created) => {
                sp.commit().await.map_err(internal_error)?;
                return Ok(created.id.into());
            }
            // Taken since the read above, by a writer that is not an ingest.
            Err(DbError::DuplicateKey { .. }) => sp.rollback().await.map_err(internal_error)?,
            Err(e) => return Err(internal_error(e)),
        }
    }
    let key = epigraph_crypto::AgentSigner::generate().public_key();
    let agent = epigraph_core::Agent::new(key, Some(name.to_string()));
    AgentRepository::create_seed_derived_conn(conn, &agent)
        .await
        .map(|a| a.id.into())
        .map_err(internal_error)
}

/// Every entry's node, created where there is none, by entry index with
/// whether it was created. Entries of one identity get one node.
///
/// A missing node is created only under a lock every ingest takes for that
/// identity, and only after looking again under it, so concurrent ingests of
/// one author agree on the node.
pub(super) async fn find_or_create(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    doc: &Document<'_>,
    entries: &[(usize, Identity, &str)],
) -> Result<HashMap<usize, (Found, bool)>, ServiceError> {
    let mut out = HashMap::with_capacity(entries.len());
    let mut missing = Vec::new();
    for (idx, identity, name) in entries {
        match find(conn, viewer, doc, identity, name).await? {
            Some(found) => {
                out.insert(*idx, (found, false));
            }
            None => missing.push((*idx, identity, *name)),
        }
    }
    if missing.is_empty() {
        return Ok(out);
    }
    let locks: Vec<String> = missing
        .iter()
        .map(|(_, identity, _)| identity.lock_name(doc.scope))
        .collect();
    IngestAuthorRepository::lock_identities_conn(conn, &locks)
        .await
        .map_err(internal_error)?;
    let mut made: HashMap<&Identity, Found> = HashMap::new();
    for (idx, identity, name) in missing {
        if let Some(found) = made.get(identity) {
            out.insert(idx, (*found, false));
            continue;
        }
        let (found, created) = match find(conn, viewer, doc, identity, name).await? {
            Some(found) => (found, false),
            None => {
                let id = create(conn, doc.scope, identity, name).await?;
                (Found::Node { id, record: true }, true)
            }
        };
        made.insert(identity, found);
        out.insert(idx, (found, created));
    }
    Ok(out)
}

/// The node this document already lists BY NAME for the spelling `name`: the
/// one an entry that now says more about its author (an `agent_id`, an ORCID)
/// takes the place of.
pub(super) async fn listed_by_name(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    doc: &Document<'_>,
    name: &str,
) -> Result<Option<Uuid>, ServiceError> {
    if !doc.edges.iter().any(PaperAuthorEdge::by_name) {
        return Ok(None);
    }
    let identity = Identity::of(name, None);
    let (recorded, holder) = public_name_nodes(conn, viewer, name).await?;
    let own = match doc.scope {
        Some(group) => group_node(conn, group, &identity, name).await?,
        None => None,
    };
    Ok([recorded, holder, own]
        .into_iter()
        .flatten()
        .find(|id| doc.lists_by_name(*id)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use epigraph_crypto::did_key::normalize_author_name;

    #[test]
    fn a_plain_ascii_name_is_known_by_what_its_key_hashes() {
        for name in ["Ada Quill", "  ada   QUILL ", "J. O'Neil-Ray", "a_b 9"] {
            assert_eq!(name_identity(name), normalize_author_name(name), "{name:?}");
            assert!(key_is_exact(name), "{name:?}");
        }
    }

    #[test]
    fn letters_outside_ascii_keep_names_apart() {
        for (a, b) in [
            ("Hoa Tran", "H\u{f2}a Tran"),
            ("Eva M\u{fc}ller", "Eva M\u{f6}ller"),
            ("Eva M\u{f6}ller", "Eva Moller"),
            ("Eva M\u{fc}ller", "Eva Mller"),
            ("\u{738b}\u{4f1f}", "\u{674e}\u{5a1c}"),
            (
                "\u{418}\u{432}\u{430}\u{43d}",
                "\u{41e}\u{43b}\u{435}\u{433}",
            ),
            ("!!", "??"),
        ] {
            assert_ne!(name_identity(a), name_identity(b), "{a} / {b}");
        }
        assert!(!key_is_exact("\u{738b}\u{4f1f}"));
        assert!(!key_is_exact("Eva M\u{fc}ller"));
    }

    #[test]
    fn a_key_holder_is_an_author_only_under_its_own_name() {
        assert!(same_name(Some("Eva M\u{fc}ller"), "eva  m\u{fc}ller"));
        assert!(!same_name(Some("Eva M\u{fc}ller"), "Eva M\u{f6}ller"));
        assert!(!same_name(Some("Eva M\u{fc}ller"), "Eva Mller"));
        assert!(!same_name(None, "Eva M\u{fc}ller"));
        // Another name, even one a node's key does not rule out.
        assert!(!same_name(Some("Ada B. Quill"), "Ada Quill"));
        assert!(!same_name(None, "Ada Quill"));
    }

    /// Every key a node may be stored under, as literals: a change to any of
    /// them orphans the author nodes already written.
    #[test]
    fn the_keys_of_existing_author_nodes_do_not_change() {
        let hex = |key: [u8; 32]| key.iter().map(|b| format!("{b:02x}")).collect::<String>();
        // (name, its identity, whether its key is exact, its name key, its group key)
        for (name, identity, exact, by_name, by_group) in [
            (
                "Ada Quill",
                "ada_quill",
                true,
                "59d97c946d26f2e637e64eef525d97891b324a9e15c8a0658c590b61c6d41648",
                "25cfc213fde8604a3d717946feaf9a5ce1538fa85120e4eb0a37cd838f25788c",
            ),
            (
                "  J. O'Neil-Ray  ",
                "j_oneil-ray",
                true,
                "ea412d88824f69b0ce7517ee2e1e37a0bf7138e50769ee1ebe75bf39b210cf48",
                "f7a40cdb3496f4bb5ebdacb43b2ee23e997632e20f7325870462973cf1d6e7b7",
            ),
            (
                "Eva M\u{fc}ller",
                "eva_m\u{fc}ller",
                false,
                "287b5a6b5cc4567774d590baa99e7e387eccc889c849f0846ebfc8912adcaf77",
                "f945f0375d3982bc84c1de0226a69b3d774d11ed28f538efbba45a90bdf82915",
            ),
            (
                "\u{738b}\u{4f1f}",
                "\u{738b}\u{4f1f}",
                false,
                "52b6f2f25debaf47b8dc9af216258572ed6966a8978b9725882ef243f16497b0",
                "0f203d0f2c1e9f0b8eceb2a3ff5353d39e251b94e4500072ccddb2c8b80a678c",
            ),
            (
                "!! ??",
                "!! ??",
                false,
                "6ff884f128b81eb23fd2bef6238d36b70444ac100947478c1b927feccf7a6fc5",
                "81518d360270498f964b6d2c58ba29180e0efe837870b215999467c43f71ce5d",
            ),
            (
                "a ! b",
                "a__b",
                true,
                "1ba23b242c9a9f2941dd7d75330be5ebeb59372451b3f2a7b56f040093942c10",
                "3a982ecd2782e2488ffabc5b4f295d69151904d6bbb7ba319dabb5404c9e70b0",
            ),
        ] {
            let id = Identity::of(name, None);
            assert_eq!(id, Identity::Name(identity.to_string()), "{name:?}");
            assert_eq!(key_is_exact(name), exact, "{name:?}");
            assert_eq!(hex(name_key(name)), by_name, "{name:?}");
            assert_eq!(hex(group_author_key(None, name)), by_group, "{name:?}");
        }
        // Under an ORCID the name has no part in the group key.
        assert_eq!(
            hex(group_author_key(Some("0000-0002-1825-0097"), "Ada Quill")),
            "22aff88f5349c4b148fc932a85e7ec97e2121247ec9352e9b05e279e44c9fa96"
        );
    }
}

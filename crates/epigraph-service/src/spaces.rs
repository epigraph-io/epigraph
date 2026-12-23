//! The `space` parameter of the embedding readers (backlog e54da21d): `recall`,
//! `recall_with_context`, `list_themes`, `get_theme` and `find_workflow`, and
//! the HTTP twins of the first two.
//!
//! A reader names the embedding space it searches. Omitting the parameter, or
//! naming the default space, is `Ok(None)` here: no registry read, and the
//! caller runs exactly the path it ran before the parameter existed. Any other
//! live space is a [`StoredSpace`], and the query must be embedded by THAT
//! space's provider: two spaces' vectors are never compared, and no provider
//! stands in for another.

use epigraph_db::{
    visibility::Viewer, EmbeddingSpaceRepository, StoredSpace, DEFAULT_EMBEDDING_SPACE,
    OFFLINE_EMBEDDING_SPACE,
};

use crate::errors::ServiceError;
use crate::recall::RecallHost;

fn is_default(name: Option<&str>) -> bool {
    name.is_none_or(|n| n == DEFAULT_EMBEDDING_SPACE)
}

/// The stored space `name` names, or `None` for the default space.
///
/// # Errors
/// [`ServiceError::InvalidParams`] for the offline 3072 space, a retired space
/// or a name the registry does not hold; whatever `host.read_as` refuses with;
/// [`ServiceError::Fault`] for a database failure.
pub async fn resolve_space(
    host: &impl RecallHost,
    viewer: &Viewer,
    name: Option<&str>,
) -> Result<Option<StoredSpace>, ServiceError> {
    let Some(name) = name.filter(|n| !is_default(Some(n))) else {
        return Ok(None);
    };
    if name == OFFLINE_EMBEDDING_SPACE {
        return Err(ServiceError::InvalidParams(format!(
            "space {OFFLINE_EMBEDDING_SPACE} is offline-only: claims.embedding_3072 is written \
             only by `epigraph-cli reembed`, so it misses every claim written since the last \
             re-embed; omit space to search the default"
        )));
    }
    let mut read = host.read_as(viewer, "embedding_space").await?;
    let rows = EmbeddingSpaceRepository::list(&mut *read)
        .await
        .map_err(crate::errors::db_fault)?;
    read.commit().await.map_err(crate::errors::db_fault)?;
    match rows.iter().find(|r| r.name == name) {
        None => Err(ServiceError::InvalidParams(format!(
            "unknown embedding space {name:?}; omit space to search {DEFAULT_EMBEDDING_SPACE}"
        ))),
        Some(row) if !row.holds_claims() => Err(ServiceError::InvalidParams(format!(
            "embedding space {name:?} holds {} vectors, not claim vectors; omit space to search \
             {DEFAULT_EMBEDDING_SPACE}",
            row.holds
        ))),
        Some(row) => StoredSpace::from_row(row).map(Some).ok_or_else(|| {
            ServiceError::InvalidParams(format!(
                "embedding space {name:?} is retired and cannot be searched"
            ))
        }),
    }
}

/// The refusal for a space this server has no embedding provider for. Never a
/// fallback to the default: that would answer from a space the caller did not
/// ask for.
#[must_use]
pub fn no_provider(space: &StoredSpace) -> ServiceError {
    ServiceError::InvalidParams(format!(
        "this server has no embedding provider for space {:?}, so it cannot embed a query into \
         it; omit space to search {DEFAULT_EMBEDDING_SPACE}",
        space.name()
    ))
}

/// The space a reader core was handed is the one its parameters name.
///
/// The caller resolves the space before it embeds the query and passes both
/// on. A front end that forgot to resolve would otherwise answer a request
/// for one space from another without a word.
///
/// # Errors
/// [`ServiceError::InvalidParams`] when they differ.
pub fn require_named_space(
    named: Option<&str>,
    space: Option<&StoredSpace>,
) -> Result<(), ServiceError> {
    let agrees = match space {
        None => is_default(named),
        Some(s) => named == Some(s.name()),
    };
    if agrees {
        return Ok(());
    }
    Err(ServiceError::InvalidParams(format!(
        "this surface cannot search embedding space {:?}",
        named.unwrap_or(DEFAULT_EMBEDDING_SPACE)
    )))
}

/// Refuse an option that reads vectors or centroids only the default space
/// has. Each needs a per-space table that does not exist yet
/// (`docs/architecture/embedding-spaces.md`), and dropping the option without
/// a word would hand back a page the caller did not ask for.
pub(crate) fn refuse_default_space_only(
    space: Option<&StoredSpace>,
    requested: bool,
    option: &str,
    reads: &str,
) -> Result<(), ServiceError> {
    match space {
        Some(s) if requested => Err(ServiceError::InvalidParams(format!(
            "{option} cannot be combined with space {:?}: {reads} exist only in \
             {DEFAULT_EMBEDDING_SPACE}. Drop one.",
            s.name()
        ))),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A front end that did not resolve the space it was asked for, or resolved
    /// another, is refused; the default agrees with no space only.
    #[test]
    fn the_resolved_space_must_be_the_named_one() {
        let space = StoredSpace::from_row(&epigraph_db::EmbeddingSpaceRow {
            id: uuid::Uuid::nil(),
            name: "local-8".into(),
            model: "test-model".into(),
            dimension: 8,
            weights_hash: None,
            retired: false,
            holds: "claims".into(),
        })
        .expect("a stored space");
        for (named, resolved, agrees) in [
            (None, None, true),
            (Some(DEFAULT_EMBEDDING_SPACE), None, true),
            (Some("local-8"), Some(&space), true),
            (Some("local-8"), None, false),
            (Some("local-9"), Some(&space), false),
            (None, Some(&space), false),
        ] {
            assert_eq!(
                require_named_space(named, resolved).is_ok(),
                agrees,
                "{named:?} resolved to {resolved:?}"
            );
        }
    }
}

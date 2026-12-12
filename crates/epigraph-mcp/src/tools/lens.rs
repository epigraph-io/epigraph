//! The optional `(frame, perspective)` read lens, with this crate's error
//! shape. The rule (parse, both-or-neither, existence) is
//! `epigraph_service::lens`, shared with the recall core; see there.

use uuid::Uuid;

use crate::errors::{from_service, McpError};

/// See [`epigraph_service::lens::resolve_lens`].
///
/// # Errors
/// `INVALID_PARAMS` when exactly one of the pair is supplied, or when a present
/// id is not a valid UUID.
pub fn resolve_lens(
    frame_id: Option<&str>,
    perspective_id: Option<&str>,
) -> Result<Option<(Uuid, Uuid)>, McpError> {
    epigraph_service::lens::resolve_lens(frame_id, perspective_id).map_err(from_service)
}

/// See [`epigraph_service::lens::resolve_lens_get_belief`].
///
/// # Errors
/// `INVALID_PARAMS` when `perspective_id` is present without `frame_id`, or when
/// a present id is not a valid UUID.
pub fn resolve_lens_get_belief(
    frame_id: Option<&str>,
    perspective_id: Option<&str>,
) -> Result<Option<(Uuid, Uuid)>, McpError> {
    epigraph_service::lens::resolve_lens_get_belief(frame_id, perspective_id).map_err(from_service)
}

/// See [`epigraph_service::lens::validate_lens_exists`].
///
/// # Errors
/// `INVALID_PARAMS` naming the missing entity; `INTERNAL_ERROR` on a database
/// failure.
pub async fn validate_lens_exists(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    perspective_id: Uuid,
) -> Result<(), McpError> {
    epigraph_service::lens::validate_lens_exists(conn, viewer, frame_id, perspective_id)
        .await
        .map_err(from_service)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_lens_both_absent_is_none() {
        assert!(resolve_lens(None, None).unwrap().is_none());
    }

    #[test]
    fn resolve_lens_only_one_present_errors() {
        // Both directions of the both-or-neither rule must reject.
        assert!(resolve_lens(Some(&Uuid::new_v4().to_string()), None).is_err());
        assert!(resolve_lens(None, Some(&Uuid::new_v4().to_string())).is_err());
    }

    #[test]
    fn resolve_lens_both_present_parses() {
        let f = Uuid::new_v4();
        let p = Uuid::new_v4();
        let got = resolve_lens(Some(&f.to_string()), Some(&p.to_string()))
            .unwrap()
            .unwrap();
        assert_eq!(got, (f, p));
    }

    #[test]
    fn resolve_lens_bad_uuid_names_the_field() {
        let p = Uuid::new_v4().to_string();
        let err = resolve_lens(Some("not-a-uuid"), Some(&p)).unwrap_err();
        assert!(err.message.contains("frame_id"), "msg: {}", err.message);
    }

    #[test]
    fn get_belief_frame_alone_is_unlensed() {
        // frame_id alone is legitimate for get_belief (framed-but-unlensed).
        assert!(
            resolve_lens_get_belief(Some(&Uuid::new_v4().to_string()), None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn get_belief_perspective_without_frame_errors() {
        let p = Uuid::new_v4().to_string();
        assert!(resolve_lens_get_belief(None, Some(&p)).is_err());
    }

    #[test]
    fn get_belief_full_lens_parses() {
        let f = Uuid::new_v4();
        let p = Uuid::new_v4();
        let got = resolve_lens_get_belief(Some(&f.to_string()), Some(&p.to_string()))
            .unwrap()
            .unwrap();
        assert_eq!(got, (f, p));
    }
}

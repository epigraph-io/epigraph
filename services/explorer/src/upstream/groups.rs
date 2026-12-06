//! `GET /api/v1/groups/mine`: the caller's live group memberships, read to
//! scope the per-viewer response cache (backlog 757d5cdb).
//!
//! The BFF holds no access logic of its own: every read goes upstream with
//! the viewer's bearer, and upstream decides what that viewer may see. The
//! one place the BFF can still serve something upstream would now refuse is
//! its response cache ([`crate::ttl::ResponseCache`]), whose entries outlive
//! the request that filled them. What a viewer may read changes when their
//! group memberships change (a revocation, a new membership, a role or group
//! status change; a key-epoch rotation follows a membership change), so
//! every cache key carries a fingerprint of the membership set and a changed
//! set never matches an entry filled under the old one.

use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{Api, UpstreamError};
use crate::auth::RequestAuth;

/// `GET /api/v1/groups/mine` (`team_groups.rs`, scope `groups:read`). Only
/// the fields the fingerprint reads; `invitations` is ignored, since a
/// pending invitation grants nothing.
///
/// No field has a serde default: upstream always sends all three, and a
/// default would turn an answer of the wrong shape (a renamed or wrapped
/// field, a proxy's `{}`) into a constant fingerprint that survives every
/// revocation. Missing fields are a decode error, which bypasses the cache.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
pub struct MyGroups {
    pub groups: Vec<MyGroup>,
}

/// One live membership.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct MyGroup {
    pub group_id: Uuid,
    /// The caller's highest live role in the group.
    pub role: String,
    /// `active`, `suspended` or `deprovisioned`.
    pub status: String,
}

impl MyGroups {
    /// 32 hex of sha256 over the sorted `(group_id, role, status)` rows: equal
    /// for equal membership sets in any order, different when a membership is
    /// added or revoked or its role or group status changes. The display name
    /// is left out, so renaming a group does not empty anyone's cache.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let mut rows = self.groups.clone();
        rows.sort();
        rows.dedup();
        // JSON of a list of fixed-shape objects is an unambiguous encoding.
        let encoded = serde_json::to_vec(&rows).unwrap_or_default();
        let digest = Sha256::digest(&encoded);
        digest[..16].iter().map(|b| format!("{b:02x}")).collect()
    }
}

impl Api<'_> {
    /// `GET /api/v1/groups/mine`.
    pub async fn my_groups(&self) -> Result<MyGroups, UpstreamError> {
        self.get("/api/v1/groups/mine").await
    }
}

/// Set once the "cache bypassed for want of `groups:read`" warning is logged.
static WARNED_NO_GROUPS_SCOPE: AtomicBool = AtomicBool::new(false);

/// This viewer's part of every [`crate::state::AppState::cache`] key: the
/// viewer ([`RequestAuth::cache_key`]) plus the fingerprint of their live
/// memberships, read now.
///
/// - `Ok(Some(scope))`: key the cache with `scope`.
/// - `Ok(None)`: the memberships could not be read, but the viewer's data
///   calls are unaffected (403 without `groups:read`, 404 on an older API,
///   another 4xx, a 5xx, an answer of the wrong shape). The caller must
///   neither read nor write the cache, since an entry keyed on an unknown
///   membership set could outlive a revocation, and makes its data calls
///   uncached.
/// - `Err(e)`: the call failed in a way the data calls would share (the
///   session ended, the bearer was refused, the API timed out, was
///   unreachable or rate-limited the viewer with a 429). The caller fails
///   with `e` and makes no data call: going on uncached would only spend
///   more of the same budget or wait out the same deadline again.
///
/// An anonymous caller belongs to no group, so needs no upstream call.
///
/// Read this BEFORE the data it keys, never concurrently with it: the data
/// must be at least as new as the membership set it is filed under, or a
/// body read before a revocation could be filed under the revoked set.
pub async fn cache_scope(api: &Api<'_>) -> Result<Option<String>, UpstreamError> {
    let auth = api.auth();
    if matches!(auth, RequestAuth::Anonymous) {
        return Ok(Some(auth.cache_key()));
    }
    match api.my_groups().await {
        Ok(groups) => Ok(Some(format!(
            "{}:g{}",
            auth.cache_key(),
            groups.fingerprint()
        ))),
        Err(e) if fails_the_request(&e) => Err(e),
        Err(UpstreamError::Forbidden { message }) => {
            if !WARNED_NO_GROUPS_SCOPE.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    %message,
                    "GET /api/v1/groups/mine refused (no groups:read on the viewer's token?); \
                     the response cache is bypassed for such viewers"
                );
            }
            Ok(None)
        }
        Err(e @ UpstreamError::Decode(_)) => {
            tracing::warn!(error = %e, "GET /api/v1/groups/mine answer undecodable; response cache bypassed");
            Ok(None)
        }
        Err(e) => {
            tracing::debug!(error = %e, "memberships unreadable; response cache bypassed");
            Ok(None)
        }
    }
}

/// HTTP 429 Too Many Requests.
const TOO_MANY_REQUESTS: u16 = 429;

/// Whether a failed membership read means the viewer's data calls would fail
/// the same way, so the request should fail now rather than go on uncached.
fn fails_the_request(e: &UpstreamError) -> bool {
    match e {
        UpstreamError::SessionExpired
        | UpstreamError::Unauthorized { .. }
        | UpstreamError::Timeout
        | UpstreamError::Transport(_) => true,
        UpstreamError::Rejected { status, .. } => *status == TOO_MANY_REQUESTS,
        UpstreamError::NotFound { .. }
        | UpstreamError::Forbidden { .. }
        | UpstreamError::Server { .. }
        | UpstreamError::Decode(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(id: u128, role: &str, status: &str) -> MyGroup {
        MyGroup {
            group_id: Uuid::from_u128(id),
            role: role.into(),
            status: status.into(),
        }
    }

    #[test]
    fn only_failures_the_data_calls_would_share_fail_the_request() {
        let rejected = |status| UpstreamError::Rejected {
            status,
            kind: None,
            message: String::new(),
        };
        for e in [
            UpstreamError::SessionExpired,
            UpstreamError::Unauthorized {
                message: String::new(),
            },
            UpstreamError::Timeout,
            UpstreamError::Transport("reset".into()),
            rejected(429),
        ] {
            assert!(fails_the_request(&e), "{e:?} should fail the request");
        }
        for e in [
            UpstreamError::Forbidden {
                message: String::new(),
            },
            UpstreamError::NotFound {
                message: String::new(),
            },
            rejected(400),
            rejected(405),
            UpstreamError::Server {
                status: 500,
                message: String::new(),
            },
            UpstreamError::Decode("shape".into()),
        ] {
            assert!(!fails_the_request(&e), "{e:?} should only bypass the cache");
        }
    }

    fn fp(rows: Vec<MyGroup>) -> String {
        MyGroups { groups: rows }.fingerprint()
    }

    #[test]
    fn fingerprint_ignores_order_and_tracks_every_field() {
        let base = fp(vec![g(1, "reader", "active"), g(2, "admin", "active")]);
        assert_eq!(base.len(), 32);
        assert_eq!(
            base,
            fp(vec![g(2, "admin", "active"), g(1, "reader", "active")]),
            "order is not part of the set"
        );
        for changed in [
            vec![g(1, "reader", "active")],
            vec![
                g(1, "reader", "active"),
                g(2, "admin", "active"),
                g(3, "reader", "active"),
            ],
            vec![g(1, "writer", "active"), g(2, "admin", "active")],
            vec![g(1, "reader", "suspended"), g(2, "admin", "active")],
        ] {
            assert_ne!(base, fp(changed.clone()), "{changed:?}");
        }
        assert_ne!(fp(vec![]), base);
    }

    #[test]
    fn the_answer_decodes_without_the_fields_it_ignores() {
        let v: MyGroups = serde_json::from_value(serde_json::json!({
            "groups": [{"group_id": Uuid::from_u128(7), "display_name": "x", "kind": "team",
                        "status": "active", "role": "reader", "created_by": null,
                        "invitable": true}],
            "invitations": [{"invitation_id": Uuid::from_u128(8)}]
        }))
        .unwrap();
        assert_eq!(v.groups, vec![g(7, "reader", "active")]);
    }

    /// Review of 757d5cdb: an answer of the wrong shape must not decode to
    /// "no groups", whose fingerprint would never change on a revocation.
    #[test]
    fn an_answer_of_the_wrong_shape_does_not_decode() {
        let row = |drop: &str| {
            let mut r = serde_json::json!({
                "group_id": Uuid::from_u128(7), "status": "active", "role": "reader"
            });
            r.as_object_mut().unwrap().remove(drop);
            r
        };
        for body in [
            serde_json::json!({}),
            serde_json::json!({"memberships": []}),
            serde_json::json!({"data": {"groups": []}}),
            serde_json::json!({"groups": [row("role")]}),
            serde_json::json!({"groups": [row("status")]}),
            serde_json::json!({"groups": [row("group_id")]}),
        ] {
            assert!(
                serde_json::from_value::<MyGroups>(body.clone()).is_err(),
                "{body} decoded"
            );
        }
    }
}

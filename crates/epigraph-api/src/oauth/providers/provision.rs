//! Provider-agnostic provisioning: synthesize client_id, find-or-create, issue tokens.

// UNSCOPED-POOL-EXEMPT: Pre-authentication provisioning: synthesizes a client and issues
// its first tokens. It runs before the identity it creates exists, so there is no Viewer it
// could be scoped to.

use axum::{http::StatusCode, Json};
use chrono::{Duration, Utc};

use super::traits::{ExternalIdentity, ExternalIdentityProvider};
use crate::errors::ApiError;
use crate::oauth::token::TokenResponse;
use crate::state::AppState;

/// Find-or-create the per-user `human` OAuth client for a validated external identity,
/// WITHOUT issuing any tokens. Synthesizes `client_id = "{provider}:{subject}"`, returns
/// the existing row if present, else auto-provisions one (when the provider permits) with
/// the provider's default scopes and emits an audit row.
///
/// This is the consent-gated path: the Google callback (authorization-code flow) needs the
/// resolved client's `id` + `granted_scopes` to record on the authorize session and render
/// the consent screen, but must NOT mint tokens until the user clicks Allow. The token-
/// issuing `provision_external_user` is a thin wrapper over this plus access/refresh minting.
#[cfg(feature = "db")]
pub async fn provision_external_user_client(
    state: &AppState,
    provider: &dyn ExternalIdentityProvider,
    identity: &ExternalIdentity,
) -> Result<epigraph_db::repos::oauth_client::OAuthClientRow, ApiError> {
    use epigraph_db::repos::oauth_client::OAuthClientRepository;

    let email = identity.email.clone().unwrap_or_default();
    let name = identity.name.clone().unwrap_or_else(|| email.clone());

    // Email-allowlist gate. Placed at the TOP of the find-or-create path — BEFORE
    // get_by_client_id — so it covers BOTH the new-provision branch AND the
    // existing-client branch (an identity provisioned once then later removed from
    // the allowlist must stop authenticating), and ALL three call sites
    // (token.rs, device.rs, and authorize.rs which calls this inner fn directly
    // for the consent screen, bypassing the token-minting wrapper).
    //
    // Semantics (PR-02 — FAIL CLOSED; this INVERTS the previous default):
    // * No allowlist at all (both lists empty) -> DENY, unless the operator has
    //   explicitly set `allow_all_identities`. This branch used to be the
    //   ALLOW-ALL path, i.e. any identity the IdP authenticated got a `human`
    //   client carrying write scopes. `build_registry` additionally refuses to
    //   boot in this posture under EPIGRAPH_ENV=production.
    // * An allowlist IS configured -> require a verified email (Google may
    //   assert an unverified address; CloudflareAccess hardcodes
    //   email_verified=true so it is unaffected) AND a case-insensitive match.
    let allowed_emails = provider.allowed_emails();
    let allowed_domains = provider.allowed_domains();
    if allowed_emails.is_empty() && allowed_domains.is_empty() && !state.config.allow_all_identities
    {
        tracing::warn!(
            provider = provider.name(),
            "Denied external provisioning: provider has no identity allowlist and \
             allow_all_identities is false"
        );
        emit_oauth_audit(
            &state.db_pool,
            "oauth_provision_denied",
            false,
            serde_json::json!({
                "provider": provider.name(),
                "reason": "no_allowlist_and_allow_all_identities_false",
            }),
        );
        return Err(ApiError::Forbidden {
            reason: "provider has no identity allowlist and allow_all_identities is false".into(),
        });
    }
    let allowlist_configured = !allowed_emails.is_empty() || !allowed_domains.is_empty();
    if allowlist_configured {
        let denied = !identity.email_verified
            || !super::config::email_is_allowed(&email, allowed_emails, allowed_domains);
        if denied {
            tracing::warn!(
                provider = provider.name(),
                email = %email,
                email_verified = identity.email_verified,
                "Denied external provisioning: identity not in provider email allowlist"
            );
            emit_oauth_audit(
                &state.db_pool,
                "oauth_provision_denied",
                false,
                serde_json::json!({
                    "provider": provider.name(),
                    "subject": identity.subject,
                    "email": email,
                    "email_verified": identity.email_verified,
                    "reason": "email_not_in_allowlist",
                }),
            );
            return Err(ApiError::Forbidden {
                reason: "email not authorized for this provider".into(),
            });
        }
    }

    let oauth_client_id = format!("{}:{}", provider.name(), identity.subject);

    match OAuthClientRepository::get_by_client_id(&state.db_pool, &oauth_client_id).await {
        Ok(Some(c)) => Ok(c),
        Ok(None) => {
            if !provider.auto_provision() {
                return Err(ApiError::Forbidden {
                    reason: "user not provisioned and auto_provision disabled".into(),
                });
            }
            // A retired scope (`epigraph_auth::RETIRED_SCOPES`) a deployment's
            // `default_scopes` still lists is not granted: no gate checks it.
            let configured = provider.default_scopes().to_vec();
            let scopes = epigraph_auth::without_retired_scopes(configured.clone());
            if scopes.len() != configured.len() {
                tracing::warn!(
                    provider = provider.name(),
                    retired = ?configured
                        .iter()
                        .filter(|s| epigraph_auth::is_retired_scope(s))
                        .collect::<Vec<_>>(),
                    "providers.toml default_scopes lists retired scopes; not granted (remove them)"
                );
            }
            // The canonical service-client names are `bootstrap_clients`' own.
            // An identity that carries one still signs in; only the stored
            // label differs.
            let reserved = epigraph_core::canonical_scopes::is_reserved_client_name;
            let client_name = if !reserved(&name) {
                &name
            } else if !email.is_empty() && !reserved(&email) {
                &email
            } else {
                &oauth_client_id
            };
            let id = OAuthClientRepository::create(
                &state.db_pool,
                &oauth_client_id,
                None,
                client_name,
                "human",
                &scopes,
                &scopes,
                "active",
                None,
                None,
                None,
                Some(&email),
                None, // redirect_uris: provisioned via Google OIDC, not a registered redirect
            )
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("Failed to create human client: {e}"),
            })?;
            tracing::info!(
                provider = provider.name(),
                client_id = %oauth_client_id,
                email = %email,
                "Auto-provisioned human OAuth client"
            );
            emit_oauth_audit(
                &state.db_pool,
                "oauth_human_provisioned",
                true,
                serde_json::json!({
                    "provider": provider.name(),
                    "client_id": oauth_client_id,
                    "email": email,
                }),
            );
            OAuthClientRepository::get_by_id(&state.db_pool, id)
                .await
                .map_err(|e| ApiError::InternalError {
                    message: e.to_string(),
                })?
                .ok_or(ApiError::InternalError {
                    message: "Failed to read newly created client".into(),
                })
        }
        Err(e) => Err(ApiError::InternalError {
            message: e.to_string(),
        }),
    }
}

#[cfg(feature = "db")]
pub async fn provision_external_user(
    state: &AppState,
    provider: &dyn ExternalIdentityProvider,
    identity: &ExternalIdentity,
    requested_scope: Option<&str>,
    grant: crate::oauth::scopes::MintGrant,
) -> Result<(StatusCode, Json<TokenResponse>), ApiError> {
    use epigraph_db::repos::refresh_token::RefreshTokenRepository;

    let client = provision_external_user_client(state, provider, identity).await?;

    let ttl = Duration::hours(1);
    // The request's intersection with the client's scopes, through the mint
    // chokepoint (never the elevation scope; the admin-only scopes per
    // migration 128's switch), under the grant that reached this mint (the
    // token endpoint's assertion grant or the redirect exchange).
    let requested_scopes = match requested_scope {
        Some(req) => req
            .split(' ')
            .map(|s| s.to_string())
            .filter(|s| client.granted_scopes.contains(s))
            .collect::<Vec<_>>(),
        None => client.granted_scopes.clone(),
    };
    // The refresh chain stores the consent, not the chokepoint's output; see
    // `crate::oauth::scopes::chain_scopes`.
    let chain_scopes = crate::oauth::scopes::chain_scopes(requested_scopes.clone());
    let effective_scopes =
        crate::oauth::scopes::grantable(state, client.id, requested_scopes, grant).await;

    // The FOURTH token-mint site (the other three are in oauth/token.rs). It
    // previously passed literal `None` for both owner_id and agent_id, so every
    // externally provisioned human held a token with no principal at all.
    // `client.agent_id` is the warm-path shortcut; `client_type` is no longer
    // passed at all — `ensure_for_client` reads it from the locked row, so this
    // site can no longer disagree with what is stored (it hardcoded "human").
    let agent_id =
        crate::oauth::token::principal_agent_id(state, client.id, client.agent_id).await?;

    // The refresh row is inserted BEFORE the access token is signed, so the
    // access token can name its family (a new row is its own family,
    // migration 118); see `oauth::token::binds_refresh_family`. If the signing
    // fails, the row is left unreturned and can never be presented.
    let (refresh_token, refresh_id) = {
        use rand::Rng;
        let raw: [u8; 32] = rand::thread_rng().gen();
        let token_str = hex::encode(raw);
        let hash = blake3::hash(&raw);
        let refresh_ttl = Duration::days(30);
        let refresh_id = RefreshTokenRepository::create(
            &state.db_pool,
            hash.as_bytes(),
            client.id,
            &chain_scopes,
            Utc::now() + refresh_ttl,
        )
        .await
        .map_err(|e| ApiError::InternalError {
            message: e.to_string(),
        })?;
        (token_str, refresh_id)
    };

    let binding = if crate::oauth::token::binds_refresh_family("human") {
        epigraph_auth::AccessTokenBinding::family(refresh_id)
    } else {
        epigraph_auth::AccessTokenBinding::NONE
    };
    let (access_token, _jti) = state
        .jwt_config
        .issue_access_token(
            client.id,
            effective_scopes.clone(),
            "human",
            client.owner_id,
            Some(agent_id),
            ttl,
            binding,
        )
        .map_err(|e| ApiError::InternalError {
            message: format!("JWT signing failed: {e}"),
        })?;

    Ok((
        StatusCode::OK,
        Json(TokenResponse {
            access_token,
            token_type: "Bearer".into(),
            expires_in: ttl.num_seconds(),
            refresh_token: Some(refresh_token),
            scope: effective_scopes.join(" "),
            issued_token_type: None,
        }),
    ))
}

/// Fire-and-forget audit row emit. Failure to write is logged at warn level only.
#[cfg(feature = "db")]
pub fn emit_oauth_audit(
    pool: &sqlx::PgPool,
    event_type: &str,
    success: bool,
    details: serde_json::Value,
) {
    use epigraph_db::repos::security_event::{SecurityEventRepository, SecurityEventRow};
    let pool = pool.clone();
    let row = SecurityEventRow {
        id: uuid::Uuid::new_v4(),
        event_type: event_type.to_string(),
        agent_id: None,
        success: Some(success),
        details,
        ip_address: None,
        user_agent: None,
        correlation_id: None,
        created_at: chrono::Utc::now(),
    };
    tokio::spawn(async move {
        if let Err(e) = SecurityEventRepository::log(&pool, row).await {
            tracing::warn!("Failed to persist OAuth audit event: {e}");
        }
    });
}

//! Starting an EpiGraph API, as library calls.
//!
//! [`boot`] is the whole startup: every gate, the state, the background
//! tasks and the router. `bin/server.rs::main` calls it, and a program that
//! embeds the API calls it too, with its
//! [`RouterExtension`](crate::routes::extensions::RouterExtension)s, and so
//! starts under the same refusals ([`BootRefusal`]).
//!
//! The two gate functions it runs are public for a program that builds its
//! own [`AppState`](crate::state::AppState) and mounts
//! [`create_router_with_extensions`](crate::routes::create_router_with_extensions)
//! itself; such a program must call them, since the router does not.
//!
//! [`check_env_gates`] is the environment half, run before any connection:
//! the maintenance-DSN refusal, the JWT key gate, and the refusals of a
//! rate-limit, proxy, serving, request-pool, passkey or resource-metadata
//! setting that does not parse. It returns the parsed settings
//! ([`EnvPosture`]) so the caller reads each variable once.
//!
//! [`check_db_posture`] is the database half: every read-only refusal the
//! server makes about the database its request pool reaches. It does not
//! migrate (`EPIGRAPH_MIGRATE_ON_BOOT` is an action on a different DSN, and
//! `epigraph-migrate` owns the database-ahead refusal), and it does not run
//! the session-GUC probe, which needs the
//! [`ScopedPool`](epigraph_db::ScopedPool) and its GUC mode
//! (`ScopedPool::probe_session_gucs`).

mod start;

pub use start::{boot, BootHandles};

use std::cell::RefCell;
use std::ffi::OsString;
use std::fmt;
use std::sync::Arc;

use epigraph_db::PgPool;

use crate::migrate::PgvectorVersionError;
use crate::routes::search::SearchCursorKey;
use crate::routes::webhooks::{WEBHOOK_SECRET_KEY_ENV, WEBHOOK_SECRET_KEY_ID_ENV};
use crate::security::rate_limit::RateLimitSettings;
use crate::serving::{RequestPoolSettings, ServeSettings};
use crate::state::{ApiConfig, AppState};

/// Why a startup gate refused to let this process serve. Its `Display` is
/// the reason; [`BootRefusal::line`] is the whole line the server prints
/// before it exits 1 ([`BootRefusal::Startup`] and
/// [`BootRefusal::ResourceMetadataUrl`] it reports otherwise).
#[derive(Debug)]
#[non_exhaustive]
pub enum BootRefusal {
    /// `MAINTENANCE_DATABASE_URL` is set in a request-serving process
    /// (operator decision D9, [`crate::state::request_unit_may_start`]).
    MaintenanceDsn(&'static str),
    /// This variable is set to something that is not valid Unicode. Read as
    /// unset, a key or a gate would be dropped in silence.
    NotUnicode(String),
    /// The JWT key gate ([`epigraph_auth::check_kernel_jwt_keys`]) refused
    /// the configured keys; the reason does not echo a key.
    JwtKeys(String),
    /// A rate-limit or trusted-proxy variable does not parse
    /// ([`RateLimitSettings::from_lookup`]).
    RateLimit(String),
    /// A serving variable (bind address, timeouts, body limit) does not
    /// parse ([`ServeSettings::from_lookup`]).
    Serving(String),
    /// A request-pool variable does not parse
    /// ([`RequestPoolSettings::from_lookup`]).
    RequestPool(String),
    /// The passkey relying-party configuration is partial or malformed
    /// ([`epigraph_passkey::PasskeyConfig::from_lookup`]).
    PasskeyConfig(epigraph_passkey::ConfigError),
    /// The passkey relying party cannot be built from its configuration
    /// ([`epigraph_passkey::Passkeys::new`]).
    PasskeyRelyingParty(epigraph_passkey::PasskeyError),
    /// `EPIGRAPH_RESOURCE_METADATA_URL` (or the URL derived from
    /// `EPIGRAPH_PUBLIC_BASE_URL`) cannot be advertised in a
    /// `WWW-Authenticate` challenge
    /// ([`crate::errors::validate_resource_metadata_url`]). The server logs
    /// this one through `tracing` (with `url` and `error` fields) rather
    /// than printing [`BootRefusal::line`].
    ResourceMetadataUrl {
        /// The rejected URL.
        url: String,
        /// Why it was rejected.
        error: String,
    },
    /// `EPIGRAPH_EXPLORER_BASE_URL` is set and cannot be redirected to
    /// ([`crate::routes::records::parse_explorer_base`]).
    #[cfg(feature = "db")]
    ExplorerBaseUrl(String),
    /// The pgvector floor ([`crate::migrate::check_pgvector_version`]):
    /// below 0.8.0 every semantic search fails on `hnsw.iterative_scan`.
    Pgvector(PgvectorVersionError),
    /// The test-only software-attestation passkey policy on a database armed
    /// for operator binding
    /// ([`crate::passkey_boot::check_software_attestation_boot`]).
    SoftwareAttestation(String),
    /// A privileged DSN on a database armed for operator binding
    /// ([`epigraph_db::operator_binding::check_request_unit_boot`]).
    OperatorBinding(String),
    /// A tenancy trigger is missing or disabled
    /// ([`AppState::assert_tenancy_triggers_armed_on`]).
    TenancyTriggers(epigraph_db::DbError),
    /// The RLS posture verdict refused ([`AppState::assert_rls_posture_on`]).
    RlsPosture(epigraph_db::DbError),
    /// Two of the [`RouterExtension`](crate::routes::extensions::RouterExtension)s
    /// given to [`boot`] share this name.
    DuplicateExtension(String),
    /// The key that seals webhook signing secrets is set but unusable
    /// ([`crate::routes::webhooks::WebhookSecretKey::from_env`]).
    WebhookSecretKey(crate::routes::webhooks::WebhookSecretKeyError),
    /// `EPIGRAPH_MIGRATE_ON_BOOT` is set and no migration DSN is usable
    /// ([`crate::migrate::migration_dsn_from_env`]).
    MigrationDsn(String),
    /// `EPIGRAPH_MIGRATE_ON_BOOT` is set and the migration database cannot
    /// be reached.
    MigrationDatabase {
        /// The variable that named the database.
        var: &'static str,
        /// Why it cannot be reached.
        error: String,
    },
    /// The API's edge signing key is set but unusable, or not its own
    /// ([`crate::edge_signer`]).
    EdgeSigner(String),
    /// A startup step failed: `DATABASE_URL` is unset, the database cannot
    /// be reached, the session-GUC probe or a migration failed, a setting of
    /// the state does not parse, or the providers registry was refused. The
    /// server panics with this text (exit status 101).
    Startup(String),
}

impl fmt::Display for BootRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MaintenanceDsn(refusal) => f.write_str(refusal),
            Self::NotUnicode(var) => f.write_str(&crate::not_unicode(var)),
            Self::JwtKeys(reason) => f.write_str(reason),
            Self::RateLimit(reason) => write!(f, "rate limiting is misconfigured: {reason}"),
            Self::Serving(reason) => write!(f, "serving is misconfigured: {reason}"),
            Self::RequestPool(reason) => {
                write!(f, "the request pool is misconfigured: {reason}")
            }
            Self::PasskeyConfig(e) => write!(f, "{e}"),
            Self::PasskeyRelyingParty(e) => write!(f, "{e}"),
            Self::ResourceMetadataUrl { url, error } => write!(
                f,
                "EPIGRAPH_RESOURCE_METADATA_URL is unusable; refusing to start: {url:?}: {error}"
            ),
            #[cfg(feature = "db")]
            Self::ExplorerBaseUrl(reason) => write!(
                f,
                "EPIGRAPH_EXPLORER_BASE_URL is unusable; refusing to start: {reason}"
            ),
            Self::Pgvector(e) => write!(f, "refusing to serve: {e}"),
            Self::SoftwareAttestation(refusal) | Self::OperatorBinding(refusal) => {
                f.write_str(refusal)
            }
            Self::TenancyTriggers(e) => {
                write!(f, "refusing to serve: tenancy triggers are not armed: {e}")
            }
            Self::RlsPosture(e) => {
                write!(f, "refusing to serve: RLS posture assertion failed: {e}")
            }
            Self::DuplicateExtension(name) => write!(
                f,
                "router extension {name:?} is registered twice; each name mounts exactly one \
                 prefix"
            ),
            Self::WebhookSecretKey(e) => write!(
                f,
                "the webhook secret key ({WEBHOOK_SECRET_KEY_ENV} / \
                 {WEBHOOK_SECRET_KEY_ID_ENV}) is misconfigured: {e}. Set both correctly, \
                 or unset both to run without webhooks."
            ),
            Self::MigrationDsn(reason) => {
                write!(f, "EPIGRAPH_MIGRATE_ON_BOOT is set: {reason}")
            }
            Self::MigrationDatabase { var, error } => write!(
                f,
                "EPIGRAPH_MIGRATE_ON_BOOT is set and the migration database ({var}) cannot be \
                 reached: {error}"
            ),
            Self::EdgeSigner(refusal) => write!(f, "refusing to start: {refusal}"),
            Self::Startup(failure) => f.write_str(failure),
        }
    }
}

impl std::error::Error for BootRefusal {}

impl BootRefusal {
    /// The line `bin/server.rs` prints to stderr for this refusal before it
    /// exits 1: the JWT key gate's [`crate::state::jwt_key_refusal`] text,
    /// `FATAL: ` before a setting that does not parse, `ERROR: ` before
    /// every other reason.
    #[must_use]
    pub fn line(&self) -> String {
        match self {
            Self::JwtKeys(reason) => crate::state::jwt_key_refusal(reason),
            Self::RateLimit(_) | Self::Serving(_) | Self::RequestPool(_) => {
                format!("FATAL: {self}")
            }
            _ => format!("ERROR: {self}"),
        }
    }
}

/// What [`check_env_gates`] parsed, for the caller to build the process from
/// (each variable is read once, by the gate).
#[non_exhaustive]
pub struct EnvPosture {
    /// The token-signing config, built from the keys the JWT gate admitted
    /// ([`AppState::with_jwt_config`] installs it).
    pub jwt_config: Arc<crate::oauth::JwtConfig>,
    /// The search key cursors' MAC key, derived from `EPIGRAPH_JWT_SECRET`,
    /// or random when that is unset
    /// ([`AppState::with_search_cursor_key`] installs it).
    pub search_cursor_key: SearchCursorKey,
    /// The rate-limit and trusted-proxy settings.
    pub rate_limit: RateLimitSettings,
    /// The bind address, request timeout, shutdown grace and body limit.
    pub serve: ServeSettings,
    /// The request pool's size and statement timeout.
    pub request_pool: RequestPoolSettings,
    /// The passkey relying-party configuration; `None` when passkeys are not
    /// configured.
    pub passkey_config: Option<epigraph_passkey::PasskeyConfig>,
    /// The relying party built from [`Self::passkey_config`]; `None` exactly
    /// when that is.
    pub passkeys: Option<epigraph_passkey::Passkeys>,
    /// `EPIGRAPH_PUBLIC_BASE_URL`, or `http://localhost:8080` when unset.
    pub public_base_url: String,
    /// The RFC 9728 resource-metadata URL to advertise on every 401:
    /// `EPIGRAPH_RESOURCE_METADATA_URL`, or the document
    /// [`ApiConfig::resource_metadata_url`] derives from
    /// [`Self::public_base_url`]. Validated; not yet installed
    /// ([`crate::errors::init_resource_metadata_url`] is the caller's).
    pub resource_metadata_url: String,
    /// `EPIGRAPH_REQUIRE_SIGNATURES`: a submitted packet must carry a valid
    /// signature ([`ApiConfig::require_packet_signatures`]).
    pub require_packet_signatures: bool,
    /// `EPIGRAPH_EXPLORER_BASE_URL`; `None` when unset
    /// ([`AppState::with_explorer_base`] installs it).
    #[cfg(feature = "db")]
    pub explorer_base: Option<epigraph_engine::export::prov::RecordIriBase>,
}

impl fmt::Debug for EnvPosture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = f.debug_struct("EnvPosture");
        #[cfg(feature = "db")]
        out.field("explorer_base", &self.explorer_base);
        // The algorithm only: the config holds the signing key.
        out.field("jwt_config", &self.jwt_config.signing_algorithm())
            .field("search_cursor_key", &self.search_cursor_key)
            .field("rate_limit", &self.rate_limit)
            .field("serve", &self.serve)
            .field("request_pool", &self.request_pool)
            .field("passkey_config", &self.passkey_config)
            .field("passkeys", &self.passkeys.as_ref().map(|_| "Passkeys"))
            .field("public_base_url", &self.public_base_url)
            .field("resource_metadata_url", &self.resource_metadata_url)
            .field("require_packet_signatures", &self.require_packet_signatures)
            .finish()
    }
}

/// Refuse to start on an unsafe or unparseable environment, in the server's
/// order, before any connection:
///
/// 1. `MAINTENANCE_DATABASE_URL` set (operator decision D9): first, so on a
///    misconfigured unit it is the only thing reported;
/// 2. the JWT key gate: neither `EPIGRAPH_JWT_SIGNING_KEY` nor a real
///    `EPIGRAPH_JWT_SECRET`, or a dev secret as the only key, unless
///    `EPIGRAPH_ALLOW_INSECURE_SECRET` is set; a malformed signing key is
///    refused even then;
/// 3. a rate-limit or trusted-proxy value that does not parse;
/// 4. a serving value (bind address, timeouts, body limit) that does not
///    parse;
/// 5. a request-pool value that does not parse;
/// 6. a partial or malformed passkey relying-party configuration, then one
///    the relying party cannot be built from;
/// 7. a resource-metadata URL that cannot be embedded in a header;
/// 8. an Explorer address that cannot be redirected to.
///
/// `EPIGRAPH_REQUIRE_SIGNATURES`, `RERANK_ENDPOINT` and the belief-mode flags
/// are read here too:
/// any text is a value of theirs, so none of it is refused.
///
/// A variable these gates read that is set but is not Unicode is refused too,
/// before any refusal that follows from reading it as unset.
///
/// It logs nothing: what is in force is the caller's to log, from the
/// returned [`EnvPosture`].
///
/// # Errors
/// The first [`BootRefusal`] met, in the order above.
pub fn check_env_gates() -> Result<EnvPosture, BootRefusal> {
    check_env_gates_from_os(|name| std::env::var_os(name), |path| std::fs::read(path))
}

/// [`check_env_gates`] over the raw values `get_os` answers. The first
/// variable read that is not Unicode is the refusal, whatever the gates made of
/// its absence.
fn check_env_gates_from_os(
    get_os: impl Fn(&str) -> Option<OsString>,
    read_file: impl Fn(&str) -> std::io::Result<Vec<u8>>,
) -> Result<EnvPosture, BootRefusal> {
    let refused = RefCell::new(None);
    let posture = check_env_gates_from(
        |name| {
            crate::unicode_value(name, get_os(name)).unwrap_or_else(|_| {
                refused.borrow_mut().get_or_insert_with(|| name.to_string());
                None
            })
        },
        read_file,
    );
    match refused.into_inner() {
        Some(var) => Err(BootRefusal::NotUnicode(var)),
        None => posture,
    }
}

/// [`check_env_gates`] reading each variable through `get` (its value, `None`
/// when unset) and each passkey file through `read_file`, instead of the
/// process environment and file system.
///
/// # Errors
/// As [`check_env_gates`].
pub fn check_env_gates_from(
    get: impl Fn(&str) -> Option<String>,
    read_file: impl Fn(&str) -> std::io::Result<Vec<u8>>,
) -> Result<EnvPosture, BootRefusal> {
    crate::state::request_unit_may_start(get(epigraph_db::MAINTENANCE_DATABASE_URL).as_deref())
        .map_err(BootRefusal::MaintenanceDsn)?;

    let allow_insecure =
        crate::state::allow_insecure_secret(get("EPIGRAPH_ALLOW_INSECURE_SECRET").as_deref());
    let signing_key = get(epigraph_auth::JWT_SIGNING_KEY_VAR);
    let jwt_secret = get("EPIGRAPH_JWT_SECRET");
    epigraph_auth::check_kernel_jwt_keys(
        signing_key.as_deref(),
        jwt_secret.as_deref(),
        allow_insecure,
    )
    .map_err(BootRefusal::JwtKeys)?;
    let jwt_config =
        crate::oauth::JwtConfig::from_kernel_env(signing_key.as_deref(), jwt_secret.as_deref())
            .map_err(BootRefusal::JwtKeys)?;
    let search_cursor_key = SearchCursorKey::from_jwt_secret(jwt_secret.as_deref());

    let rate_limit = RateLimitSettings::from_lookup(&get).map_err(BootRefusal::RateLimit)?;
    let serve = ServeSettings::from_lookup(&get).map_err(BootRefusal::Serving)?;
    let request_pool = RequestPoolSettings::from_lookup(&get).map_err(BootRefusal::RequestPool)?;

    let passkey_config = epigraph_passkey::PasskeyConfig::from_lookup(&get, &read_file)
        .map_err(BootRefusal::PasskeyConfig)?;
    let passkeys = passkey_config
        .clone()
        .map(epigraph_passkey::Passkeys::new)
        .transpose()
        .map_err(BootRefusal::PasskeyRelyingParty)?;

    let public_base_url =
        get("EPIGRAPH_PUBLIC_BASE_URL").unwrap_or_else(|| "http://localhost:8080".to_string());
    // Not blank-as-unset: a set but empty value is the operator's, and is
    // refused below rather than replaced by the derived URL.
    let resource_metadata_url = get("EPIGRAPH_RESOURCE_METADATA_URL").unwrap_or_else(|| {
        ApiConfig {
            public_base_url: public_base_url.clone(),
            ..ApiConfig::default()
        }
        .resource_metadata_url()
    });
    if let Err(error) = crate::errors::validate_resource_metadata_url(&resource_metadata_url) {
        return Err(BootRefusal::ResourceMetadataUrl {
            url: resource_metadata_url,
            error,
        });
    }

    #[cfg(feature = "db")]
    let explorer_base = get("EPIGRAPH_EXPLORER_BASE_URL")
        .map(|raw| crate::routes::records::parse_explorer_base(&raw))
        .transpose()
        .map_err(BootRefusal::ExplorerBaseUrl)?;

    let require_packet_signatures = get("EPIGRAPH_REQUIRE_SIGNATURES")
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    // Read per request by the rerank client; here so that one that is not
    // Unicode refuses the start.
    get(epigraph_engine::rerank::RERANK_ENDPOINT_ENV);
    // `belief_modes::current` parses these; read here so that one that is not
    // Unicode is refused. Its default is the weaker mode of either guard.
    for flag in epigraph_engine::belief_modes::env_vars() {
        get(flag);
    }

    Ok(EnvPosture {
        #[cfg(feature = "db")]
        explorer_base,
        require_packet_signatures,
        jwt_config: Arc::new(jwt_config),
        search_cursor_key,
        rate_limit,
        serve,
        request_pool,
        passkey_config,
        passkeys,
        public_base_url,
        resource_metadata_url,
    })
}

/// The JWT key gate on its own, as the server binary's `--check-jwt-keys` runs
/// it before a restart: [`check_env_gates`]'s reading of `signing_key`
/// (`EPIGRAPH_JWT_SIGNING_KEY`) and `secret` (`EPIGRAPH_JWT_SECRET`), without
/// the development opt-out.
///
/// # Errors
/// Why the server would refuse them. No reason echoes a key.
pub fn check_jwt_keys(
    signing_key: Option<OsString>,
    secret: Option<OsString>,
) -> Result<(), String> {
    let read = |var, raw| crate::unicode_value(var, raw).map_err(|var| crate::not_unicode(&var));
    epigraph_auth::check_kernel_jwt_keys(
        read(epigraph_auth::JWT_SIGNING_KEY_VAR, signing_key)?.as_deref(),
        read("EPIGRAPH_JWT_SECRET", secret)?.as_deref(),
        false,
    )
}

/// The PUBLIC JWK Set of the kernel's Ed25519 `signing_key` (the value of
/// `EPIGRAPH_JWT_SIGNING_KEY`), as one line of JSON: the document an API
/// started with that key serves at `/.well-known/jwks.json`. What the server
/// binary's `--print-jwks` prints, so a verifier can be given the key before
/// the API signs with it.
///
/// It takes the signing key alone: `EPIGRAPH_JWT_SECRET` has no public half
/// and is no input here.
///
/// # Errors
/// No key (unset or blank): an HS256 kernel has nothing to publish, and an
/// empty set is one every verifier refuses. Or a key that does not parse
/// ([`epigraph_auth::parse_ed25519_seed`]). Neither reason echoes the value.
pub fn public_jwks_json(signing_key: Option<&str>) -> Result<String, String> {
    let key = signing_key
        .filter(|key| !key.trim().is_empty())
        .ok_or_else(|| {
            format!(
                "{} is not set, so there is no public key to print",
                epigraph_auth::JWT_SIGNING_KEY_VAR
            )
        })?;
    let seed = epigraph_auth::parse_ed25519_seed(key)?;
    let jwks = epigraph_auth::JwtConfig::from_ed25519_seed(&seed).jwks();
    serde_json::to_string(&jwks).map_err(|e| format!("the JWK Set does not serialize: {e}"))
}

/// The inputs [`check_db_posture`] cannot read from the pool.
#[derive(Debug, Clone, Copy)]
pub struct DbPostureOptions<'a> {
    /// The unit name the operator-binding boot line is logged under (the
    /// server passes `"epigraph-api"`).
    pub unit: &'a str,
    /// Whether the configured passkey relying party took the TEST-ONLY
    /// software-attestation policy
    /// (`epigraph_passkey::PasskeyConfig::allows_software_attestation`);
    /// `false` when no relying party is configured.
    pub allows_software_attestation: bool,
}

/// Refuse to serve a database whose posture is unsafe, in the server's order:
///
/// 1. the pgvector floor: below 0.8.0 every semantic search fails, so a
///    corpus that cannot be searched is not served (`epigraph-migrate` runs
///    the same check after migrating; this also covers a server started
///    without that step);
/// 2. the software-attestation flag on an operator-binding-armed database
///    (before 3, so on a privileged DSN of an armed database the flag, not
///    the DSN, is the reason given);
/// 3. a privileged DSN on an operator-binding-armed database (operator
///    ruling OQ-7 (b): on such a DSN the trigger checks the author column
///    alone). An unarmed database (dev, CI) is not refused;
/// 4. missing or disabled tenancy triggers. After migration 074 there is no
///    DEFAULT left to catch an undeclared write, so a disabled trigger is not
///    a degraded mode;
/// 5. the connection-posture WARNINGS
///    ([`AppState::warn_on_privileged_connection_on`]; fatal would stop CI
///    and development booting), logged before 6 so a merely unusual posture
///    is described before it is judged;
/// 6. the RLS posture verdict, staged on the connecting role
///    ([`crate::state::rls_verdict`] carries the argument).
///
/// Call it on the request pool after migrations and before serving. It
/// spawns nothing: the server's running posture watch
/// (`epigraph_db::operator_binding::spawn_posture_watch`) is the caller's
/// ([`boot`] spawns it).
///
/// # Errors
/// The first [`BootRefusal`] met, in the order above.
pub async fn check_db_posture(
    pool: &PgPool,
    opts: DbPostureOptions<'_>,
) -> Result<(), BootRefusal> {
    let version = crate::migrate::check_pgvector_version(pool)
        .await
        .map_err(BootRefusal::Pgvector)?;
    tracing::info!(pgvector = %version, "pgvector version ok");

    crate::passkey_boot::check_software_attestation_boot(pool, opts.allows_software_attestation)
        .await
        .map_err(BootRefusal::SoftwareAttestation)?;

    epigraph_db::operator_binding::check_request_unit_boot(pool, opts.unit)
        .await
        .map_err(BootRefusal::OperatorBinding)?;

    AppState::assert_tenancy_triggers_armed_on(pool)
        .await
        .map_err(BootRefusal::TenancyTriggers)?;

    if let Err(e) = AppState::warn_on_privileged_connection_on(pool).await {
        tracing::warn!(error = %e, "could not read the connection posture");
    }

    AppState::assert_rls_posture_on(pool)
        .await
        .map_err(BootRefusal::RlsPosture)?;
    Ok(())
}

#[cfg(test)]
mod env_gate_tests {
    use super::*;
    use std::collections::HashMap;

    const D9_LINE: &str = "ERROR: MAINTENANCE_DATABASE_URL is set; a request-serving process \
        never holds the maintenance DSN (operator decision D9). Remove it from this unit's \
        EnvironmentFile; cascades are applied by epigraph-cascade-replay.timer.";
    const MALFORMED_KEY: &str = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
    const JUNK_PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

    /// The gates over exactly `vars` (nothing else is set) and one readable
    /// file, `/ca.pem`, holding a PEM block that is not a certificate.
    fn gates(vars: &[(&str, &str)]) -> Result<EnvPosture, BootRefusal> {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        check_env_gates_from(
            |name| vars.get(name).cloned(),
            |path| match path {
                "/ca.pem" => Ok(JUNK_PEM.as_bytes().to_vec()),
                _ => Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
            },
        )
    }

    fn refusal(vars: &[(&str, &str)]) -> BootRefusal {
        gates(vars).expect_err("the gates must refuse")
    }

    /// Past the JWT key gate with no key: the dev/CI opt-out.
    const INSECURE: (&str, &str) = ("EPIGRAPH_ALLOW_INSECURE_SECRET", "1");

    #[test]
    fn a_maintenance_dsn_is_refused_before_every_other_gate() {
        let r = refusal(&[
            ("MAINTENANCE_DATABASE_URL", "postgres://maint@db/epigraph"),
            ("EPIGRAPH_JWT_SIGNING_KEY", MALFORMED_KEY),
            ("EPIGRAPH_RATE_LIMIT_RPM", "abc"),
        ]);
        assert!(matches!(r, BootRefusal::MaintenanceDsn(_)), "{r:?}");
        assert_eq!(r.line(), D9_LINE);
        assert!(!r.line().contains("secret"), "{}", r.line());
    }

    /// Every variable the gates read, one at a time, set to bytes that are not
    /// Unicode: refused by name, without the value. The names are recorded
    /// from the gates' own reads, so a variable added to them is covered.
    #[cfg(unix)]
    #[test]
    fn a_value_that_is_not_unicode_is_refused_and_not_read_as_unset() {
        use std::collections::BTreeSet;
        use std::os::unix::ffi::OsStringExt;

        // A configured relying party, and none (which reads every passkey
        // variable to say so).
        let clean: [&[(&str, &str)]; 2] = [
            &[
                INSECURE,
                ("EPIGRAPH_WEBAUTHN_RP_ID", "example.org"),
                ("EPIGRAPH_WEBAUTHN_ORIGIN", "https://example.org"),
                ("EPIGRAPH_WEBAUTHN_ALLOW_SOFTWARE_ATTESTATION", "1"),
            ],
            &[INSECURE],
        ];
        let mut covered = BTreeSet::new();
        for vars in clean {
            let read = RefCell::new(BTreeSet::new());
            let value = |name: &str| {
                vars.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| OsString::from(*v))
            };
            let no_file =
                |_: &str| Err::<Vec<u8>, _>(std::io::Error::from(std::io::ErrorKind::NotFound));
            check_env_gates_from_os(
                |name| {
                    read.borrow_mut().insert(name.to_string());
                    value(name)
                },
                no_file,
            )
            .expect("CALIBRATION: the clean environment passes");
            for var in read.into_inner() {
                let r = check_env_gates_from_os(
                    |name| {
                        if name == var {
                            Some(OsString::from_vec(b"made-up-value-\xff".to_vec()))
                        } else {
                            value(name)
                        }
                    },
                    no_file,
                )
                .expect_err(&var);
                assert!(
                    matches!(&r, BootRefusal::NotUnicode(v) if *v == var),
                    "{r:?}"
                );
                assert!(r.line().contains(&var), "{}", r.line());
                assert!(!r.line().contains("made-up"), "{}", r.line());
                covered.insert(var);
            }
        }
        for var in [
            epigraph_db::MAINTENANCE_DATABASE_URL,
            epigraph_auth::JWT_SIGNING_KEY_VAR,
            "EPIGRAPH_JWT_SECRET",
            "EPIGRAPH_REQUIRE_SIGNATURES",
            "RERANK_ENDPOINT",
            "EPIGRAPH_COMPOUND_WRITE_GUARD",
            "EPIGRAPH_CONTRADICT_COMPOUND_GUARD",
        ]
        .iter()
        .chain(epigraph_passkey::config::ALL_ENV)
        {
            assert!(covered.contains(*var), "CALIBRATION: {var} was not read");
        }
    }

    #[test]
    fn packet_signatures_are_required_when_asked_for() {
        for (value, required) in [("1", true), ("TRUE", true), ("yes", true), ("off", false)] {
            let posture = gates(&[INSECURE, ("EPIGRAPH_REQUIRE_SIGNATURES", value)]).unwrap();
            assert_eq!(posture.require_packet_signatures, required, "{value}");
        }
        assert!(!gates(&[INSECURE]).unwrap().require_packet_signatures);
    }

    #[test]
    fn a_blank_maintenance_dsn_is_not_refused() {
        let posture = gates(&[("MAINTENANCE_DATABASE_URL", "  "), INSECURE]);
        assert!(posture.is_ok(), "{posture:?}");
    }

    #[test]
    fn a_malformed_signing_key_is_refused_even_with_the_opt_out() {
        let r = refusal(&[
            ("EPIGRAPH_JWT_SIGNING_KEY", MALFORMED_KEY),
            INSECURE,
            ("EPIGRAPH_RATE_LIMIT_RPM", "abc"),
        ]);
        assert!(matches!(r, BootRefusal::JwtKeys(_)), "{r:?}");
        assert_eq!(
            r.line(),
            "FATAL: EPIGRAPH_JWT_SIGNING_KEY is not hex. Set EPIGRAPH_JWT_SIGNING_KEY (64 hex \
             characters, an Ed25519 seed) or a real EPIGRAPH_JWT_SECRET (>= 32 bytes, not the \
             dev literal), or set EPIGRAPH_ALLOW_INSECURE_SECRET=1 for local dev/CI."
        );
        assert!(
            !r.line().contains(MALFORMED_KEY),
            "the refusal echoes the key"
        );
    }

    #[test]
    fn no_jwt_key_without_the_opt_out_is_refused() {
        let r = refusal(&[("EPIGRAPH_RATE_LIMIT_RPM", "abc")]);
        assert!(matches!(r, BootRefusal::JwtKeys(_)), "{r:?}");
        assert!(r.line().starts_with("FATAL: "), "{}", r.line());
        assert!(r.line().contains("EPIGRAPH_JWT_SECRET"), "{}", r.line());
    }

    #[test]
    fn a_bad_rate_limit_is_refused_before_a_bad_bind_address() {
        let r = refusal(&[
            INSECURE,
            ("EPIGRAPH_RATE_LIMIT_RPM", "abc"),
            ("EPIGRAPH_BIND_ADDR", "not-an-ip"),
        ]);
        assert!(matches!(r, BootRefusal::RateLimit(_)), "{r:?}");
        assert_eq!(
            r.line(),
            "FATAL: rate limiting is misconfigured: EPIGRAPH_RATE_LIMIT_RPM=\"abc\" is not a \
             positive whole number"
        );
    }

    #[test]
    fn a_bad_trusted_proxy_list_is_refused() {
        let r = refusal(&[INSECURE, ("EPIGRAPH_TRUSTED_PROXIES", "192.0.2.1,,")]);
        assert!(matches!(r, BootRefusal::RateLimit(_)), "{r:?}");
        assert!(
            r.line()
                .starts_with("FATAL: rate limiting is misconfigured: EPIGRAPH_TRUSTED_PROXIES: "),
            "{}",
            r.line()
        );
    }

    #[test]
    fn a_bad_bind_address_is_refused_before_a_bad_pool_size() {
        let r = refusal(&[
            INSECURE,
            ("EPIGRAPH_BIND_ADDR", "not-an-ip"),
            ("EPIGRAPH_DB_MAX_CONNECTIONS", "0"),
        ]);
        assert!(matches!(r, BootRefusal::Serving(_)), "{r:?}");
        assert!(
            r.line()
                .starts_with("FATAL: serving is misconfigured: EPIGRAPH_BIND_ADDR=\"not-an-ip\" "),
            "{}",
            r.line()
        );
    }

    #[test]
    fn a_bad_pool_size_is_refused_before_a_partial_passkey_config() {
        let r = refusal(&[
            INSECURE,
            ("EPIGRAPH_DB_MAX_CONNECTIONS", "0"),
            ("EPIGRAPH_WEBAUTHN_RP_ID", "example.com"),
        ]);
        assert!(matches!(r, BootRefusal::RequestPool(_)), "{r:?}");
        assert_eq!(
            r.line(),
            "FATAL: the request pool is misconfigured: EPIGRAPH_DB_MAX_CONNECTIONS=\"0\" is not a \
             positive whole number"
        );
    }

    #[test]
    fn a_partial_passkey_config_is_refused_before_a_bad_resource_metadata_url() {
        let r = refusal(&[
            INSECURE,
            ("EPIGRAPH_WEBAUTHN_RP_ID", "example.com"),
            ("EPIGRAPH_RESOURCE_METADATA_URL", ""),
        ]);
        let BootRefusal::PasskeyConfig(e) = &r else {
            panic!("{r:?}");
        };
        assert_eq!(r.line(), format!("ERROR: {e}"));
    }

    #[test]
    fn a_relying_party_that_cannot_be_built_is_refused_before_a_bad_resource_metadata_url() {
        let r = refusal(&[
            INSECURE,
            ("EPIGRAPH_WEBAUTHN_RP_ID", "example.com"),
            ("EPIGRAPH_WEBAUTHN_ORIGIN", "https://example.com"),
            (
                "EPIGRAPH_WEBAUTHN_AAGUIDS",
                "ee882879-721c-4913-9775-3dfcce97072a",
            ),
            ("EPIGRAPH_WEBAUTHN_ATTESTATION_CA_FILE", "/ca.pem"),
            ("EPIGRAPH_RESOURCE_METADATA_URL", ""),
        ]);
        let BootRefusal::PasskeyRelyingParty(e) = &r else {
            panic!("{r:?}");
        };
        assert_eq!(r.line(), format!("ERROR: {e}"));
    }

    #[test]
    fn a_set_but_empty_resource_metadata_url_is_refused_not_derived() {
        let r = refusal(&[INSECURE, ("EPIGRAPH_RESOURCE_METADATA_URL", "")]);
        let BootRefusal::ResourceMetadataUrl { url, error } = &r else {
            panic!("{r:?}");
        };
        assert_eq!(url, "");
        assert!(error.contains("set but empty"), "{error}");
    }

    #[cfg(feature = "db")]
    #[test]
    fn an_explorer_address_is_optional_and_validated() {
        let base = |vars: &[(&str, &str)]| {
            let posture = gates(vars).expect("admitted");
            posture.explorer_base.map(|b| b.as_str().to_string())
        };
        const VAR: &str = crate::routes::records::EXPLORER_BASE_URL_ENV;
        assert_eq!(base(&[INSECURE]), None);
        assert_eq!(
            base(&[INSECURE, (VAR, "https://explorer.example/")]).as_deref(),
            Some("https://explorer.example")
        );
        for good in [
            "http://localhost:3000",
            "https://[::1]:8443/app",
            "http://192.0.2.7",
        ] {
            assert_eq!(base(&[INSECURE, (VAR, good)]).as_deref(), Some(good));
        }
        for bad in [
            "",
            "explorer.example",
            "https://explorer.exämple",
            "http://:80",
            "https://explorer.example:",
            "https://explorer.example:/app",
            "https://explorer.example:0",
            "https://explorer.example:99999",
            "https://explorer..example",
            "https://.",
        ] {
            let r = refusal(&[INSECURE, (VAR, bad)]);
            assert!(matches!(r, BootRefusal::ExplorerBaseUrl(_)), "{r:?}");
            assert!(r.to_string().contains(VAR), "{r}");
        }
    }

    #[test]
    fn a_derived_resource_metadata_url_is_validated_too() {
        let r = refusal(&[
            INSECURE,
            ("EPIGRAPH_PUBLIC_BASE_URL", "https://api.exämple"),
        ]);
        let BootRefusal::ResourceMetadataUrl { url, .. } = &r else {
            panic!("{r:?}");
        };
        assert_eq!(
            url,
            "https://api.exämple/.well-known/oauth-protected-resource"
        );
    }

    #[test]
    fn a_clean_environment_returns_what_it_parsed() {
        let posture = gates(&[
            INSECURE,
            ("EPIGRAPH_RATE_LIMIT_RPM", "42"),
            ("EPIGRAPH_TRUSTED_PROXIES", "192.0.2.10"),
            ("EPIGRAPH_BIND_ADDR", "127.0.0.1"),
            ("EPIGRAPH_DB_MAX_CONNECTIONS", "7"),
            ("EPIGRAPH_PUBLIC_BASE_URL", "https://api.example.org/"),
            ("EPIGRAPH_WEBAUTHN_RP_ID", "example.org"),
            ("EPIGRAPH_WEBAUTHN_ORIGIN", "https://example.org"),
            ("EPIGRAPH_WEBAUTHN_ALLOW_SOFTWARE_ATTESTATION", "1"),
        ])
        .expect("a clean environment passes");
        assert!(posture.rate_limit.enabled);
        assert_eq!(posture.rate_limit.per_key_rpm, 42);
        assert_eq!(
            posture.rate_limit.trusted_proxies.to_string(),
            "192.0.2.10/32"
        );
        assert_eq!(posture.serve.bind_ip.to_string(), "127.0.0.1");
        assert_eq!(posture.request_pool.max_connections, 7);
        assert_eq!(posture.public_base_url, "https://api.example.org/");
        assert_eq!(
            posture.resource_metadata_url,
            "https://api.example.org/.well-known/oauth-protected-resource"
        );
        let config = posture
            .passkey_config
            .as_ref()
            .expect("passkeys configured");
        assert!(config.allows_software_attestation());
        assert!(posture.passkeys.is_some());
    }

    #[test]
    fn an_empty_environment_with_the_opt_out_takes_every_default() {
        let posture = gates(&[INSECURE]).expect("defaults pass");
        assert!(!posture.rate_limit.enabled);
        assert_eq!(posture.serve, ServeSettings::default());
        assert_eq!(posture.request_pool, RequestPoolSettings::default());
        assert!(posture.passkey_config.is_none() && posture.passkeys.is_none());
        assert_eq!(posture.public_base_url, "http://localhost:8080");
        assert_eq!(
            posture.resource_metadata_url,
            "http://localhost:8080/.well-known/oauth-protected-resource"
        );
    }

    #[test]
    fn an_explicit_resource_metadata_url_overrides_the_derived_one() {
        let posture = gates(&[
            INSECURE,
            ("EPIGRAPH_PUBLIC_BASE_URL", "https://api.example.org"),
            (
                "EPIGRAPH_RESOURCE_METADATA_URL",
                "https://meta.example.org/.well-known/oauth-protected-resource",
            ),
        ])
        .expect("passes");
        assert_eq!(
            posture.resource_metadata_url,
            "https://meta.example.org/.well-known/oauth-protected-resource"
        );
    }
}

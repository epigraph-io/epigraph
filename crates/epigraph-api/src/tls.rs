//! TLS configuration for the EpiGraph API server

use std::ffi::OsString;
use std::path::PathBuf;

/// The certificate chain's PEM file.
pub const TLS_CERT_ENV: &str = "EPIGRAPH_TLS_CERT";
/// The private key's PEM file.
pub const TLS_KEY_ENV: &str = "EPIGRAPH_TLS_KEY";

/// TLS configuration options
#[derive(Debug, Clone)]
pub struct TlsConfig {
    /// Path to TLS certificate (PEM format)
    pub cert_path: PathBuf,
    /// Path to TLS private key (PEM format)
    pub key_path: PathBuf,
}

impl TlsConfig {
    /// The setting in `EPIGRAPH_TLS_CERT` and `EPIGRAPH_TLS_KEY`; `None` when
    /// neither is set, which is plain HTTP.
    ///
    /// # Errors
    /// Why a server with either variable set must not start: one without the
    /// other, a value that is blank or not Unicode, or a build that cannot
    /// serve HTTPS. It names the variables and never shows a value, which could
    /// be a key pasted in place of its path.
    pub fn from_env() -> Result<Option<Self>, String> {
        let config = Self::from_values(
            std::env::var_os(TLS_CERT_ENV),
            std::env::var_os(TLS_KEY_ENV),
        )?;
        if config.is_some() && cfg!(not(feature = "tls")) {
            return Err(format!(
                "{TLS_CERT_ENV} and {TLS_KEY_ENV} are set, but this server was built without the \
                 `tls` feature and cannot serve HTTPS"
            ));
        }
        Ok(config)
    }

    fn from_values(cert: Option<OsString>, key: Option<OsString>) -> Result<Option<Self>, String> {
        let read = |var: &str, raw| match crate::unicode_value(var, raw) {
            Err(var) => Err(crate::not_unicode(&var)),
            Ok(Some(v)) if v.trim().is_empty() => Err(format!("{var} is set, but blank")),
            Ok(v) => Ok(v.map(PathBuf::from)),
        };
        let alone =
            |set: &str, unset: &str| Err(format!("{set} is set without {unset}; HTTPS needs both"));
        match (read(TLS_CERT_ENV, cert)?, read(TLS_KEY_ENV, key)?) {
            (None, None) => Ok(None),
            (Some(_), None) => alone(TLS_CERT_ENV, TLS_KEY_ENV),
            (None, Some(_)) => alone(TLS_KEY_ENV, TLS_CERT_ENV),
            (Some(cert_path), Some(key_path)) => Ok(Some(Self {
                cert_path,
                key_path,
            })),
        }
    }
}

#[cfg(feature = "tls")]
impl TlsConfig {
    /// Create an axum-server RustlsConfig from this configuration.
    ///
    /// The certificate file holds the chain, leaf first. The key file holds
    /// one private key as PKCS#8 (`PRIVATE KEY`), PKCS#1 (`RSA PRIVATE KEY`)
    /// or SEC1 (`EC PRIVATE KEY`). PEM is parsed with `rustls-pki-types`'
    /// `PemObject` API (the maintained replacement for `rustls-pemfile`).
    ///
    /// The `ServerConfig` is built on an EXPLICIT crypto provider instead of
    /// `ServerConfig::builder()`. That builder reads the process-level
    /// provider, which rustls cannot infer when both its `ring` and
    /// `aws-lc-rs` features are compiled in, as they are under `tls` (reqwest
    /// and hyper-rustls bring `ring`): it panics. So the loader uses the
    /// process-level provider when an embedder installed one (for example a
    /// FIPS provider), and otherwise aws-lc-rs, the one axum-server's
    /// `tls-rustls` selects. It never installs a process-wide default itself:
    /// that would override an embedder's later choice.
    ///
    /// Validity dates are not checked: an expired certificate loads, and it is
    /// the clients that refuse it.
    ///
    /// # Errors
    /// `InvalidData` for content that does not parse or a key that is not the
    /// leaf's, else the read's own kind. The text names the variable and the
    /// fault. It never carries the PEM parser's text, which quotes the line at
    /// fault: in a key file without its line breaks, that line is the key.
    pub async fn into_rustls_config(
        self,
    ) -> Result<axum_server::tls_rustls::RustlsConfig, std::io::Error> {
        use rustls::pki_types::pem::{self, PemObject};
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use rustls::server::ParsedCertificate;
        use std::io::{Error, ErrorKind};
        use std::sync::Arc;

        let invalid = |what: String| Error::new(ErrorKind::InvalidData, what);

        let unreadable = |var: &str, e: &Error| {
            let kind = e.kind();
            Error::new(
                kind,
                format!("{var}: the file it names cannot be read: {kind}"),
            )
        };
        let bad_cert = |what: &str| {
            invalid(format!(
                "{TLS_CERT_ENV}: {}: {what}",
                self.cert_path.display()
            ))
        };
        let bad_key = |what: &str| {
            invalid(format!(
                "{TLS_KEY_ENV}: {}: {what}",
                self.key_path.display()
            ))
        };

        let cert_pem = tokio::fs::read(&self.cert_path)
            .await
            .map_err(|e| unreadable(TLS_CERT_ENV, &e))?;
        let key_pem = tokio::fs::read(&self.key_path)
            .await
            .map_err(|e| unreadable(TLS_KEY_ENV, &e))?;

        let chain = CertificateDer::pem_slice_iter(&cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| bad_cert("malformed PEM"))?;
        if chain.is_empty() {
            return Err(bad_cert("no PEM certificate found"));
        }
        // rustls parses the leaf only. Of the others, refuse what is not a
        // certificate at all; an old root it would not verify with is served.
        let encoding = rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding);
        if chain
            .iter()
            .any(|c| ParsedCertificate::try_from(c).is_err_and(|e| e == encoding))
        {
            return Err(bad_cert("a certificate in it does not parse"));
        }
        let key = PrivateKeyDer::from_pem_slice(&key_pem).map_err(|e| match e {
            pem::Error::NoItemsFound => bad_key("no unencrypted PEM private key found"),
            _ => bad_key("malformed PEM"),
        })?;

        let provider = rustls::crypto::CryptoProvider::get_default()
            .cloned()
            .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(Error::other)?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|e| match e {
                rustls::Error::InconsistentKeys(_) => invalid(format!(
                    "{TLS_CERT_ENV} / {TLS_KEY_ENV}: {} / {}: the private key does not belong to \
                     the first certificate",
                    self.cert_path.display(),
                    self.key_path.display()
                )),
                rustls::Error::InvalidCertificate(_) => {
                    bad_cert("the first certificate cannot be used")
                }
                _ => bad_key("the private key does not parse, or its type is not supported"),
            })?;
        // What axum-server's own PEM loader sets: keep HTTP/2 over ALPN.
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        Ok(axum_server::tls_rustls::RustlsConfig::from_config(
            Arc::new(config),
        ))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt as _;

    #[test]
    fn neither_variable_is_plain_http_and_both_are_https() {
        assert!(TlsConfig::from_values(None, None).unwrap().is_none());
        let both = TlsConfig::from_values(Some("/c".into()), Some("/k".into()))
            .unwrap()
            .expect("https");
        assert_eq!(
            (both.cert_path, both.key_path),
            (PathBuf::from("/c"), PathBuf::from("/k"))
        );
    }

    /// Each fault in each variable, with the other one good, bad and unset.
    #[test]
    fn a_broken_value_is_refused_by_name_whatever_the_other_is() {
        let raw = |b: &[u8]| Some(OsString::from_vec(b.to_vec()));
        for (broken, why) in [
            (raw(b"MARKER\xff"), "not valid Unicode"),
            (raw(b""), "blank"),
            (raw(b" \t\n"), "blank"),
            (raw(b"MARKER"), "is set without"),
        ] {
            let others = if why == "is set without" {
                vec![None]
            } else {
                vec![None, raw(b"/MARKER"), broken.clone()]
            };
            for other in others {
                let cert = TlsConfig::from_values(broken.clone(), other.clone()).unwrap_err();
                assert!(
                    cert.starts_with(TLS_CERT_ENV) && cert.contains(why),
                    "{cert}"
                );
                let key = TlsConfig::from_values(other.clone(), broken.clone()).unwrap_err();
                // Both broken: the certificate is named first.
                let named = if other == broken {
                    TLS_CERT_ENV
                } else {
                    TLS_KEY_ENV
                };
                assert!(key.contains(named) && key.contains(why), "{key}");
                assert!(!format!("{cert}{key}").contains("MARKER"), "{cert} {key}");
            }
        }
    }
}

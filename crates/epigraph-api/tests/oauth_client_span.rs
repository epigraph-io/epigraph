//! The spans of an OAuth client's creation carry no contact address.
//!
//! `OAuthClientRepository::create` and `create_conn` take the address as
//! `legal_contact_email`, and a sign-in whose provider sends no name passes it
//! as `client_name` too. A span goes to the log and to the trace collector.

use epigraph_db::OAuthClientRepository;
use sqlx::PgPool;

/// Collects what a `tracing` subscriber writes.
#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_clients_creation_records_no_contact_address(pool: PgPool) {
    use tracing_subscriber::fmt::format::FmtSpan;

    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_span_events(FmtSpan::NEW)
        .with_writer(move || writer.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let id = OAuthClientRepository::create(
        &pool,
        "span-client",
        None,
        "name-sentinel@example.test",
        "human",
        &[],
        &[],
        "active",
        None,
        None,
        None,
        Some("contact-sentinel@example.test"),
        None,
    )
    .await
    .expect("create");
    drop(guard);

    let stored = OAuthClientRepository::get_by_id(&pool, id)
        .await
        .expect("read")
        .expect("the client");
    assert_eq!(
        stored.legal_contact_email.as_deref(),
        Some("contact-sentinel@example.test"),
        "CALIBRATION: the address is stored"
    );
    let log = String::from_utf8(captured.0.lock().unwrap().clone()).expect("utf-8");
    // `create` runs `create_conn`, so one call opens both spans.
    for span in ["create{", "create_conn{"] {
        assert!(
            log.lines()
                .any(|l| l.contains(span) && l.contains("span-client")),
            "CALIBRATION: the {span} span is captured with its client: {log}"
        );
    }
    assert!(!log.contains("sentinel"), "{log}");
}

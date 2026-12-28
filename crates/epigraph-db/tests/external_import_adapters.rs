//! External imports (backlog 16f30831, K9): two adapters' worth of fixtures,
//! and the edge and paper import paths.
//!
//! The adapters are this file's: each turns one source shape (a bibliographic
//! feed with findings; a graph of statements and links) into the kernel's
//! import calls. Every import runs on the application role, on a transaction
//! stamped for the importer, so row security and the column grants decide as
//! they do for a request.
//!
//! What is pinned:
//!
//! * importing either fixture a second time writes nothing at all, and a
//!   changed record supersedes (claim, edge) or is reported (paper) while the
//!   rest stay no-ops;
//! * a retired record is not brought back: neither one withdrawn here nor one
//!   the source went back to;
//! * an end the importer cannot read answers like one that does not exist;
//! * a link or document already stored without the identity is reported, never
//!   doubled, whatever letter case a DOI is written in;
//! * a changed link never leaves its old edge in force;
//! * imports of one identity wait for each other, and two sources declaring
//!   their identities on one claim at once both keep them;
//! * a paper is filled only by a caller who writes its owner group;
//! * text another group already published is accepted as that claim, with the
//!   importer's re-assertion recorded, and text it holds privately is not
//!   noticed;
//! * an owner group the importer may not write in is refused before anything is
//!   looked up.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::{AgentId, Claim, TenancyDecl, TruthValue};
use epigraph_crypto::AgentSigner;
use epigraph_db::repos::edge_signature::{EdgeSignatureRepository, EdgeSigningKey};
use epigraph_db::visibility::Viewer;
use epigraph_db::{
    ClaimImport, ClaimRepository, DbError, EdgeImport, ExternalEdgeImport,
    ExternalIdentityRepository, ExternalImport, ExternalPaperImport, ExternalRef, PaperImport,
    RefusalKind, ScopedPool, ScopedTx, SessionGucMode, SupersedeActor, SupersedeTool,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::future::Future;
use std::time::Duration;
use uuid::Uuid;

const BIBLIOGRAPHIC: &str = include_str!("fixtures/external_import/bibliographic.json");
const STATEMENTS: &str = include_str!("fixtures/external_import/statements.json");

fn ext(scheme: &str, id: &str, version: Option<&str>) -> ExternalRef {
    ExternalRef::new(scheme, id, version).expect("valid identity")
}

/// One agent importing into one group, on the application role.
struct Importer {
    pool: PgPool,
    scoped: ScopedPool,
    agent: Uuid,
    group: Uuid,
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Claim(ExternalImport),
    Edge(ExternalEdgeImport),
    Paper(ExternalPaperImport),
}

impl Outcome {
    fn is_unchanged(&self) -> bool {
        matches!(
            self,
            Self::Claim(ExternalImport::Unchanged { .. })
                | Self::Edge(ExternalEdgeImport::Unchanged { .. })
                | Self::Paper(ExternalPaperImport::Unchanged { .. })
        )
    }

    fn is_inserted(&self) -> bool {
        matches!(
            self,
            Self::Claim(ExternalImport::Inserted { created: true, .. })
                | Self::Edge(ExternalEdgeImport::Inserted { .. })
                | Self::Paper(ExternalPaperImport::Inserted { .. })
        )
    }
}

impl Importer {
    async fn new(pool: &PgPool, label: &str) -> Self {
        let (agent, group) = fixture::seed_agent_with_group(pool, label).await;
        let url = fixture::database_url_for(pool).await;
        let scoped =
            ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
                .await
                .expect("app-role pool");
        Self {
            pool: pool.clone(),
            scoped,
            agent,
            group,
        }
    }

    async fn viewer(&self) -> Viewer {
        Viewer::resolve(&self.pool, self.agent)
            .await
            .expect("viewer")
    }

    async fn claim(&self, id: &ExternalRef, text: &str) -> Result<ExternalImport, DbError> {
        let (tx, out) = self.claim_open(id, text).await?;
        tx.commit().await.expect("commit");
        Ok(out)
    }

    /// [`Self::claim`], its transaction still open.
    async fn claim_open(
        &self,
        id: &ExternalRef,
        text: &str,
    ) -> Result<(ScopedTx<'_>, ExternalImport), DbError> {
        self.claim_open_in(TenancyDecl::group(self.group), id, text)
            .await
    }

    /// [`Self::claim`] in the scope `decl` names.
    async fn claim_in(
        &self,
        decl: TenancyDecl,
        id: &ExternalRef,
        text: &str,
    ) -> Result<ExternalImport, DbError> {
        let (tx, out) = self.claim_open_in(decl, id, text).await?;
        tx.commit().await.expect("commit");
        Ok(out)
    }

    async fn claim_open_in(
        &self,
        decl: TenancyDecl,
        id: &ExternalRef,
        text: &str,
    ) -> Result<(ScopedTx<'_>, ExternalImport), DbError> {
        let claim = Claim::new(
            text.to_string(),
            AgentId::from_uuid(self.agent),
            [0u8; 32],
            TruthValue::new(0.5).expect("truth"),
        );
        let viewer = self.viewer().await;
        let mut tx = self.scoped.begin_as(&viewer).await.expect("begin");
        let out = ExternalIdentityRepository::import_claim_conn(
            &mut tx,
            &viewer,
            None,
            ClaimImport {
                external: id,
                claim: &claim,
                decl,
                signer_id: None,
                actor: SupersedeActor::new(self.agent, SupersedeTool::SupersedeClaim),
                reason: "the source changed",
            },
        )
        .await?;
        Ok((tx, out))
    }

    async fn edge(
        &self,
        id: &ExternalRef,
        (source, rel, target): (Uuid, &str, Uuid),
        properties: Option<Value>,
    ) -> Result<ExternalEdgeImport, DbError> {
        self.edge_in(self.group, id, (source, rel, target), properties)
            .await
    }

    async fn edge_in(
        &self,
        group: Uuid,
        id: &ExternalRef,
        (source, relationship, target): (Uuid, &str, Uuid),
        properties: Option<Value>,
    ) -> Result<ExternalEdgeImport, DbError> {
        self.edge_signed(None, group, id, (source, relationship, target), properties)
            .await
    }

    async fn edge_signed(
        &self,
        signer: Option<&AgentSigner>,
        group: Uuid,
        id: &ExternalRef,
        (source, relationship, target): (Uuid, &str, Uuid),
        properties: Option<Value>,
    ) -> Result<ExternalEdgeImport, DbError> {
        let (tx, out) = self
            .edge_open(
                signer,
                group,
                id,
                (source, relationship, target),
                properties,
            )
            .await?;
        tx.commit().await.expect("commit");
        Ok(out)
    }

    /// [`Self::edge_signed`], its transaction still open.
    async fn edge_open(
        &self,
        signer: Option<&AgentSigner>,
        group: Uuid,
        id: &ExternalRef,
        (source, relationship, target): (Uuid, &str, Uuid),
        properties: Option<Value>,
    ) -> Result<(ScopedTx<'_>, ExternalEdgeImport), DbError> {
        let viewer = self.viewer().await;
        let mut tx = self.scoped.begin_as(&viewer).await.expect("begin");
        let out = ExternalIdentityRepository::import_edge_conn(
            &mut tx,
            &viewer,
            signer.map(|signer| EdgeSigningKey {
                signer,
                signer_id: self.agent,
            }),
            EdgeImport {
                external: id,
                source_claim: source,
                target_claim: target,
                relationship,
                properties: properties.as_ref(),
                owner_group_id: group,
            },
        )
        .await?;
        Ok((tx, out))
    }

    async fn paper(
        &self,
        id: &ExternalRef,
        key: &str,
        title: Option<&str>,
        journal: Option<&str>,
    ) -> Result<ExternalPaperImport, DbError> {
        let (tx, out) = self
            .paper_open(TenancyDecl::group(self.group), id, key, title, journal)
            .await?;
        tx.commit().await.expect("commit");
        Ok(out)
    }

    /// [`Self::paper`] in the scope `decl` names, its transaction still open.
    async fn paper_open(
        &self,
        decl: TenancyDecl,
        id: &ExternalRef,
        key: &str,
        title: Option<&str>,
        journal: Option<&str>,
    ) -> Result<(ScopedTx<'_>, ExternalPaperImport), DbError> {
        let viewer = self.viewer().await;
        let mut tx = self.scoped.begin_as(&viewer).await.expect("begin");
        let out = ExternalIdentityRepository::import_paper_conn(
            &mut tx,
            &viewer,
            PaperImport {
                external: id,
                document_key: key,
                title,
                journal,
                decl,
            },
        )
        .await?;
        Ok((tx, out))
    }

    /// Return once a session of this database waits for a lock.
    async fn wait_for_a_lock_wait(&self) {
        for _ in 0..200 {
            let waits: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                  WHERE datname = current_database() AND wait_event_type = 'Lock')",
            )
            .fetch_one(&self.pool)
            .await
            .expect("activity");
            if waits {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("CALIBRATION: the second writer never met the first");
    }

    /// Run `second` while `first` is open, commit `first` once `second` waits
    /// for a lock, and return what `second` came to.
    async fn while_open<T>(&self, first: ScopedTx<'_>, second: impl Future<Output = T>) -> T {
        let release = async {
            self.wait_for_a_lock_wait().await;
            first.commit().await.expect("commit");
        };
        let ((), out) = tokio::join!(release, second);
        out
    }

    /// The claim `id` names now, as this importer resolves it.
    async fn current(&self, id: &ExternalRef) -> Uuid {
        let viewer = self.viewer().await;
        let mut read = self.scoped.read_as(&viewer).await.expect("read");
        let found = ExternalIdentityRepository::resolve(&mut *read, &viewer, id, 10)
            .await
            .expect("resolve");
        read.commit().await.expect("commit");
        found.iter().find(|m| m.is_current).expect("a holder").id
    }

    /// Every row an import could write, in every table it could write to.
    async fn footprint(&self) -> Vec<(String, i64, Option<String>)> {
        sqlx::query_as(
            "SELECT 'claims', count(*), md5(string_agg(t::text, '|' ORDER BY t.id)) FROM claims t \
             UNION ALL \
             SELECT 'edges', count(*), md5(string_agg(t::text, '|' ORDER BY t.id)) FROM edges t \
             UNION ALL \
             SELECT 'papers', count(*), md5(string_agg(t::text, '|' ORDER BY t.id)) FROM papers t \
             UNION ALL \
             SELECT 'evidence', count(*), md5(string_agg(t::text, '|' ORDER BY t.id)) \
               FROM evidence t \
             UNION ALL \
             SELECT 'events', count(*), NULL FROM events \
             UNION ALL \
             SELECT 'crosswalk', count(*), md5(string_agg(t::text, '|' ORDER BY t::text)) \
               FROM external_identifiers t",
        )
        .fetch_all(&self.pool)
        .await
        .expect("footprint")
    }
}

/// Adapter 1: a bibliographic feed. Each item is a paper under its DOI, each
/// finding a claim under its accession.
async fn import_bibliographic(to: &Importer, feed: &Value) -> Vec<Outcome> {
    let mut out = Vec::new();
    for item in feed["items"].as_array().expect("items") {
        let doi = item["DOI"].as_str().expect("DOI");
        let first = |k: &str| item[k][0].as_str();
        let paper = to
            .paper(
                &ext("doi", doi, None),
                doi,
                first("title"),
                first("container-title"),
            )
            .await
            .expect("paper");
        out.push(Outcome::Paper(paper));
        for f in item["findings"].as_array().expect("findings") {
            let id = ext(
                "accession",
                f["accession"].as_str().expect("accession"),
                None,
            );
            let text = f["text"].as_str().expect("text");
            out.push(Outcome::Claim(to.claim(&id, text).await.expect("claim")));
        }
    }
    out
}

/// Adapter 2: a graph. Each statement is a claim under its code and revision,
/// each link an edge under its own code; ends are resolved by identity.
async fn import_statements(to: &Importer, graph: &Value) -> Vec<Outcome> {
    let mut out = Vec::new();
    for (code, s) in graph["statements"].as_object().expect("statements") {
        let id = ext("nanopub", code, s["revision"].as_str());
        let text = s["assertion"].as_str().expect("assertion");
        out.push(Outcome::Claim(to.claim(&id, text).await.expect("claim")));
    }
    for l in graph["links"].as_array().expect("links") {
        let at = |k: &str| l[k].as_str().expect("link field");
        let source = to.current(&ext("nanopub", at("from"), None)).await;
        let target = to.current(&ext("nanopub", at("to"), None)).await;
        let properties = l.get("note").map(|n| json!({ "note": n }));
        let edge = to
            .edge(
                &ext("nanopub", at("code"), None),
                (source, at("predicate"), target),
                properties,
            )
            .await
            .expect("edge");
        out.push(Outcome::Edge(edge));
    }
    out
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_bibliographic_feed_re_imports_as_a_no_op(pool: PgPool) {
    let to = Importer::new(&pool, "k9bib").await;
    let mut feed: Value = serde_json::from_str(BIBLIOGRAPHIC).expect("fixture");
    let first = import_bibliographic(&to, &feed).await;
    assert_eq!(first.len(), 5);
    assert!(first.iter().all(Outcome::is_inserted), "{first:?}");
    let before = to.footprint().await;

    let again = import_bibliographic(&to, &feed).await;
    assert!(again.iter().all(Outcome::is_unchanged), "{again:?}");
    assert_eq!(to.footprint().await, before, "a re-import writes nothing");

    // The feed now spells the DOI in lower case: still the same paper.
    feed["items"][0]["DOI"] = json!("10.5555/abc.2026.01");
    let again = import_bibliographic(&to, &feed).await;
    assert!(again.iter().all(Outcome::is_unchanged), "{again:?}");
    assert_eq!(to.footprint().await, before, "a DOI has no letter case");

    // One finding changed: it alone supersedes, with lineage.
    feed["items"][0]["findings"][1]["text"] = json!("Transfer fails on any oxide.");
    let changed = import_bibliographic(&to, &feed).await;
    let Outcome::Claim(ExternalImport::Superseded { old, new }) = changed[2] else {
        panic!("a changed record supersedes: {changed:?}");
    };
    assert_eq!(
        first[2],
        Outcome::Claim(ExternalImport::Inserted {
            claim_id: old,
            created: true
        })
    );
    let lineage: (Option<Uuid>, bool) =
        sqlx::query_as("SELECT supersedes, is_current FROM claims WHERE id = $1")
            .bind(new)
            .fetch_one(&pool)
            .await
            .expect("successor");
    assert_eq!(lineage, (Some(old), true));
    assert_eq!(changed.iter().filter(|o| o.is_unchanged()).count(), 4);
    let again = import_bibliographic(&to, &feed).await;
    assert!(again.iter().all(Outcome::is_unchanged), "{again:?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_statement_graph_re_imports_as_a_no_op(pool: PgPool) {
    let to = Importer::new(&pool, "k9graph").await;
    let mut graph: Value = serde_json::from_str(STATEMENTS).expect("fixture");
    let first = import_statements(&to, &graph).await;
    assert_eq!(first.len(), 5);
    assert!(first.iter().all(Outcome::is_inserted), "{first:?}");
    let before = to.footprint().await;

    // The same graph, one link stated from its other end (`contradicts` is
    // about the pair).
    let mut same = graph.clone();
    same["links"][1]["from"] = json!("RAaaa");
    same["links"][1]["to"] = json!("RAccc");
    for g in [&graph, &same] {
        let again = import_statements(&to, g).await;
        assert!(again.iter().all(Outcome::is_unchanged), "{again:?}");
        assert_eq!(to.footprint().await, before, "a re-import writes nothing");
    }

    // One link changed: it alone supersedes.
    graph["links"][0]["note"] = json!("partial replication");
    let changed = import_statements(&to, &graph).await;
    let Outcome::Edge(ExternalEdgeImport::Superseded { old, new }) = changed[3] else {
        panic!("a changed link supersedes: {changed:?}");
    };
    assert_eq!(
        first[3],
        Outcome::Edge(ExternalEdgeImport::Inserted { edge_id: old })
    );
    assert_eq!(changed.iter().filter(|o| o.is_unchanged()).count(), 4);
    let state: Vec<(Uuid, bool, Option<String>, bool)> = sqlx::query_as(
        "SELECT e.id, e.valid_to IS NULL, e.properties ->> 'note', x.is_current \
           FROM edges e JOIN external_identifiers x ON x.record_id = e.id \
          WHERE e.id = ANY($1) ORDER BY e.valid_to IS NULL",
    )
    .bind(vec![old, new])
    .fetch_all(&pool)
    .await
    .expect("edges");
    assert_eq!(
        state,
        vec![
            (old, false, Some("replication".into()), false),
            (new, true, Some("partial replication".into()), true)
        ],
        "the old edge is retracted and stays the identity's lineage"
    );
    let again = import_statements(&to, &graph).await;
    assert!(again.iter().all(Outcome::is_unchanged), "{again:?}");
}

/// A changed statement that links name: the links follow it, whether the
/// administrative cascade that re-points a superseded claim's edges has run
/// before the links are imported or not, and the graph is then stable.
#[sqlx::test(migrations = "../../migrations")]
async fn links_follow_a_changed_statement_and_the_graph_settles(pool: PgPool) {
    for cascaded in [false, true] {
        let to = Importer::new(&pool, &format!("k9follow-{cascaded}")).await;
        let mut graph: Value = serde_json::from_str(STATEMENTS).expect("fixture");
        let first = import_statements(&to, &graph).await;
        assert!(first.iter().all(Outcome::is_inserted), "{first:?}");

        // RAaaa is an end of both links, a directed and a symmetric one.
        graph["statements"]["RAaaa"]["assertion"] = json!("Method A reaches 85 percent.");
        graph["statements"]["RAaaa"]["revision"] = json!("2");
        let mut statements = graph.clone();
        statements["links"] = json!([]);
        let changed = import_statements(&to, &statements).await;
        let Outcome::Claim(ExternalImport::Superseded { old, new }) = changed[0] else {
            panic!("a changed statement supersedes: {changed:?}");
        };
        assert!(changed[1..].iter().all(Outcome::is_unchanged));
        if cascaded {
            let mut conn = pool.acquire().await.expect("maintenance connection");
            ClaimRepository::migrate_superseded_edges_conn(&mut conn, old, new)
                .await
                .expect("cascade");
        }

        let links = import_statements(&to, &graph).await.split_off(3);
        // The cascade moves a supporting link itself, so the import finds it
        // in place. It leaves a contradiction on the claim it was made of; the
        // source states it of the new version, so the import writes that.
        assert_eq!(links[0].is_unchanged(), cascaded, "{links:?}");
        if !cascaded {
            assert!(
                matches!(
                    links[0],
                    Outcome::Edge(ExternalEdgeImport::Superseded { .. })
                ),
                "{links:?}"
            );
        }
        assert!(
            matches!(
                links[1],
                Outcome::Edge(ExternalEdgeImport::Superseded { .. })
            ),
            "{links:?}"
        );
        for (end, in_force) in [(old, 0), (new, 2)] {
            let n: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM edges \
                  WHERE (source_id = $1 OR target_id = $1) AND valid_to IS NULL \
                    AND properties ? 'external'",
            )
            .bind(end)
            .fetch_one(&pool)
            .await
            .expect("links in force");
            assert_eq!(n, in_force, "cascaded {cascaded}: links on {end}");
        }

        let before = to.footprint().await;
        let again = import_statements(&to, &graph).await;
        assert!(again.iter().all(Outcome::is_unchanged), "{again:?}");
        assert_eq!(to.footprint().await, before, "a re-import writes nothing");
    }
}

fn refused_as_retired<T: std::fmt::Debug>(r: Result<T, DbError>) {
    match r {
        Err(DbError::InvalidData { reason }) => assert!(reason.contains("retired"), "{reason}"),
        other => panic!("a retired record is not imported again: {other:?}"),
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_retired_record_is_not_brought_back(pool: PgPool) {
    let to = Importer::new(&pool, "k9retire").await;
    let id = ext("nanopub", "RAv", None);
    to.claim(&id, "version one").await.expect("insert");
    let ExternalImport::Superseded { new, .. } =
        to.claim(&id, "version two").await.expect("supersede")
    else {
        panic!("changed content supersedes");
    };
    // The source went back to version one.
    let before = to.footprint().await;
    refused_as_retired(to.claim(&id, "version one").await);
    assert_eq!(to.footprint().await, before);
    // Version two is withdrawn here, its identity kept as lineage.
    sqlx::query(
        "UPDATE claims SET is_current = false, embedding = NULL, embedding_3072 = NULL \
          WHERE id = $1",
    )
    .bind(new)
    .execute(&pool)
    .await
    .expect("withdraw");
    refused_as_retired(to.claim(&id, "version two").await);
    // New content under the identity is a new record.
    assert!(matches!(
        to.claim(&id, "version three").await.expect("insert"),
        ExternalImport::Inserted { created: true, .. }
    ));

    let a = fixture::seed_group_claim(&pool, to.agent, to.group, "end a").await;
    let b = fixture::seed_group_claim(&pool, to.agent, to.group, "end b").await;
    let link = ext("nanopub", "RAlink", None);
    to.edge(&link, (a, "supports", b), None)
        .await
        .expect("insert");
    let ExternalEdgeImport::Superseded { new, .. } = to
        .edge(&link, (a, "refines", b), None)
        .await
        .expect("change")
    else {
        panic!("a changed link supersedes");
    };
    refused_as_retired(to.edge(&link, (a, "supports", b), None).await);
    sqlx::query("UPDATE edges SET valid_to = now() WHERE id = $1")
        .bind(new)
        .execute(&pool)
        .await
        .expect("retract");
    refused_as_retired(to.edge(&link, (a, "refines", b), None).await);
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unreadable_end_answers_like_an_unknown_one(pool: PgPool) {
    let to = Importer::new(&pool, "k9ends").await;
    let (other, other_group) = fixture::seed_agent_with_group(&pool, "k9ends-other").await;
    let mine = fixture::seed_group_claim(&pool, to.agent, to.group, "mine").await;
    let hidden = fixture::seed_group_claim(&pool, other, other_group, "not mine").await;
    let id = ext("nanopub", "RAends", None);
    for end in [hidden, Uuid::new_v4()] {
        for link in [(mine, "supports", end), (end, "supports", mine)] {
            match to.edge(&id, link, None).await {
                Err(DbError::NotFound { entity, id }) => {
                    assert_eq!((entity.as_str(), id), ("Claim", end));
                }
                other => panic!("an end the importer cannot read: {other:?}"),
            }
        }
    }
    // On a session no row security filters, the spliced predicate decides.
    let viewer = to.viewer().await;
    let mut tx = pool.begin().await.expect("begin");
    let r = ExternalIdentityRepository::import_edge_conn(
        &mut tx,
        &viewer,
        None,
        EdgeImport {
            external: &id,
            source_claim: mine,
            target_claim: hidden,
            relationship: "supports",
            properties: None,
            owner_group_id: to.group,
        },
    )
    .await;
    assert!(
        matches!(r, Err(DbError::NotFound { id, .. }) if id == hidden),
        "{r:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_import_writes_only_a_statement_link_in_the_named_group(pool: PgPool) {
    let to = Importer::new(&pool, "k9edge").await;
    let a = fixture::seed_group_claim(&pool, to.agent, to.group, "end a").await;
    let b = fixture::seed_group_claim(&pool, to.agent, to.group, "end b").await;
    let id = ext("nanopub", "RAedge", None);
    let before = to.footprint().await;

    // A link in force without the identity is reported, in either direction
    // for a symmetric relationship.
    let plain = fixture::seed_edge(&pool, a, b).await;
    let rel: String = sqlx::query_scalar("SELECT relationship FROM edges WHERE id = $1")
        .bind(plain)
        .fetch_one(&pool)
        .await
        .expect("relationship");
    sqlx::query("UPDATE edges SET relationship = 'contradicts' WHERE id = $1")
        .bind(plain)
        .execute(&pool)
        .await
        .unwrap_or_else(|e| panic!("relabel {rel}: {e}"));
    let with_plain = to.footprint().await;
    assert_ne!(with_plain, before, "CALIBRATION: the plain edge is seen");
    assert_eq!(
        to.edge(&id, (b, "CONTRADICTS", a), None)
            .await
            .expect("report"),
        ExternalEdgeImport::Undeclared {
            edge_id: plain,
            retracted: None
        }
    );

    for (what, link, properties) in [
        ("an act's edge", (a, "supersedes", b), None),
        ("authorship", (a, "AUTHORED", b), None),
        ("identity", (a, "same_as", b), None),
        ("structure", (a, "decomposes_to", b), None),
        ("an unknown word", (a, "endorses", b), None),
        ("a self-loop", (a, "supports", a), None),
        ("a list of properties", (a, "supports", b), Some(json!([]))),
        (
            "its own identities",
            (a, "supports", b),
            Some(json!({"external": []})),
        ),
        (
            "a reserved key",
            (a, "supports", b),
            Some(json!({"supersede_act": "x"})),
        ),
    ] {
        let r = to.edge(&id, link, properties).await;
        assert!(
            matches!(r, Err(DbError::InvalidData { .. })),
            "{what} is refused: {r:?}"
        );
    }
    // The database derives the edge's owner group; the import names another.
    let elsewhere = fixture::seed_group(&pool).await;
    let r = to.edge_in(elsewhere, &id, (a, "supports", b), None).await;
    assert!(
        matches!(&r, Err(DbError::InvalidData { reason }) if reason.contains("owner group")),
        "{r:?}"
    );
    assert_eq!(to.footprint().await, with_plain, "nothing was written");

    // An identity another kind holds.
    to.claim(&id, "a claim holds RAedge").await.expect("claim");
    let r = to.edge(&id, (a, "supports", b), None).await;
    assert!(
        matches!(&r, Err(DbError::InvalidData { reason }) if reason.contains("kind claim")),
        "{r:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_changed_edge_keeps_its_other_identities(pool: PgPool) {
    let to = Importer::new(&pool, "k9ids").await;
    let a = fixture::seed_group_claim(&pool, to.agent, to.group, "end a").await;
    let b = fixture::seed_group_claim(&pool, to.agent, to.group, "end b").await;
    let v1 = ext("nanopub", "RAids", Some("1"));
    let ExternalEdgeImport::Inserted { edge_id } = to
        .edge(&v1, (a, "supports", b), None)
        .await
        .expect("insert")
    else {
        panic!("a new identity inserts");
    };
    sqlx::query(
        "UPDATE edges SET properties = jsonb_set(properties, '{external}', \
         properties -> 'external' || '[{\"scheme\": \"at-uri\", \"id\": \"at://X/1\"}]') \
          WHERE id = $1",
    )
    .bind(edge_id)
    .execute(&pool)
    .await
    .expect("a second identity");
    let v2 = ext("nanopub", "RAids", Some("2"));
    assert_eq!(
        to.edge(&v2, (a, "supports", b), None).await.expect("no-op"),
        ExternalEdgeImport::Unchanged { edge_id },
        "a new version of the same content is no change"
    );
    let ExternalEdgeImport::Superseded { new, .. } = to
        .edge(&v2, (b, "supports", a), None)
        .await
        .expect("change")
    else {
        panic!("a directed link turned round is another statement");
    };
    let ids: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT scheme, external_id, version FROM external_identifiers \
          WHERE record_id = $1 AND is_current ORDER BY scheme",
    )
    .bind(new)
    .fetch_all(&pool)
    .await
    .expect("identities");
    assert_eq!(
        ids,
        vec![
            ("at-uri".into(), "at://X/1".into(), None),
            ("nanopub".into(), "RAids".into(), Some("2".into()))
        ]
    );
}

/// A record may declare its DOI as the source once spelled it. The successor
/// carries one entry for it, the import's, so its version is the new one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_changed_claim_replaces_an_earlier_spelling_of_its_doi(pool: PgPool) {
    let to = Importer::new(&pool, "k9spell").await;
    let held = fixture::seed_group_claim(&pool, to.agent, to.group, "finding one").await;
    sqlx::query("UPDATE claims SET properties = $2 WHERE id = $1")
        .bind(held)
        .bind(json!({"external": [
            {"scheme": "DOI", "id": "10.5555/Spell", "version": "1"},
            {"scheme": "nanopub", "id": "RAkeep"},
        ]}))
        .execute(&pool)
        .await
        .expect("declare");
    let ExternalImport::Superseded { old, new } = to
        .claim(&ext("doi", "10.5555/SPELL", Some("2")), "finding two")
        .await
        .expect("import")
    else {
        panic!("changed content supersedes the holder, whatever its spelling");
    };
    assert_eq!(old, held);
    let carried: Value =
        sqlx::query_scalar("SELECT properties -> 'external' FROM claims WHERE id = $1")
            .bind(new)
            .fetch_one(&pool)
            .await
            .expect("identities");
    assert_eq!(
        carried,
        json!([
            {"scheme": "nanopub", "id": "RAkeep"},
            {"scheme": "doi", "id": "10.5555/spell", "version": "2"},
        ])
    );
}

/// The identity is part of what the edge attests, on the first import and on
/// the edge that replaces it, for a directed and a symmetric relationship.
#[sqlx::test(migrations = "../../migrations")]
async fn an_imported_edge_is_attested_with_its_identity(pool: PgPool) {
    let to = Importer::new(&pool, "k9sig").await;
    let signer = AgentSigner::from_bytes(&[0x2d; 32]).expect("signer");
    sqlx::query("UPDATE agents SET public_key = $2 WHERE id = $1")
        .bind(to.agent)
        .bind(signer.public_key().as_slice())
        .execute(&pool)
        .await
        .expect("register the signer's key");
    let a = fixture::seed_group_claim(&pool, to.agent, to.group, "signed end a").await;
    let b = fixture::seed_group_claim(&pool, to.agent, to.group, "signed end b").await;
    let c = fixture::seed_group_claim(&pool, to.agent, to.group, "signed end c").await;
    let id = ext("nanopub", "RAsig", None);
    let mut edges = Vec::new();
    for link in [(a, "supports", b), (a, "contradicts", c)] {
        match to
            .edge_signed(Some(&signer), to.group, &id, link, None)
            .await
            .expect("import")
        {
            ExternalEdgeImport::Inserted { edge_id } => edges.push(edge_id),
            ExternalEdgeImport::Superseded { new, .. } => edges.push(new),
            other => panic!("each link is new: {other:?}"),
        }
    }
    let viewer = to.viewer().await;
    let mut conn = to.scoped.begin_as(&viewer).await.expect("begin");
    for edge in edges {
        let check = EdgeSignatureRepository::verify_conn(&mut conn, &viewer, edge)
            .await
            .expect("verify");
        // The first edge is retracted by the second import; an attestation
        // covers what the edge says, so retraction leaves it valid.
        let check = check.expect("readable");
        assert!(check.signed && check.signature_valid, "{check:?}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_paper_import_fills_reports_and_never_overwrites(pool: PgPool) {
    let to = Importer::new(&pool, "k9paper").await;
    let id = ext("doi", "10.5555/Paper.A", None);
    let key = "https://doi.org/10.5555/Paper.A";
    let ExternalPaperImport::Inserted { paper_id } = to
        .paper(&id, key, Some("A title"), None)
        .await
        .expect("insert")
    else {
        panic!("a new document inserts");
    };
    let stored = || async {
        sqlx::query_as::<_, (String, Option<String>, Option<String>, Value)>(
            "SELECT doi, title, journal, properties FROM papers WHERE id = $1",
        )
        .bind(paper_id)
        .fetch_one(&pool)
        .await
        .expect("paper")
    };
    let identity = json!({"external": [{"scheme": "doi", "id": "10.5555/paper.a"}]});
    assert_eq!(
        stored().await,
        (
            "10.5555/Paper.A".into(),
            Some("A title".into()),
            None,
            identity.clone()
        ),
        "the document key keeps the source's case; the identity is folded"
    );

    // A field the paper lacked, under another spelling of the DOI: filled on
    // the same row.
    assert_eq!(
        to.paper(&id, "10.5555/PAPER.a", Some("A title"), Some("J. Ex."))
            .await
            .expect("fill"),
        ExternalPaperImport::Filled { paper_id }
    );
    let filled = (
        "10.5555/Paper.A".into(),
        Some("A title".into()),
        Some("J. Ex.".into()),
        identity,
    );
    assert_eq!(stored().await, filled);
    // A field the source leaves out is not compared.
    assert_eq!(
        to.paper(&id, key, None, None).await.expect("no-op"),
        ExternalPaperImport::Unchanged { paper_id }
    );
    // Another title, journal or document: reported, nothing written.
    let before = to.footprint().await;
    for (key, title, journal) in [
        (key, Some("Another title"), Some("J. Ex.")),
        (key, None, Some("Another journal")),
        ("10.5555/paper.b", None, None),
    ] {
        assert_eq!(
            to.paper(&id, key, title, journal).await.expect("report"),
            ExternalPaperImport::Changed { paper_id }
        );
    }
    assert_eq!(to.footprint().await, before);
    assert_eq!(stored().await, filled);

    // A document already stored without the identity.
    let plain: Uuid = sqlx::query_scalar(
        "INSERT INTO papers (doi, visibility, owner_group_id) \
         VALUES ('10.5555/plain', 'group', $1) RETURNING id",
    )
    .bind(to.group)
    .fetch_one(&pool)
    .await
    .expect("plain paper");
    let before = to.footprint().await;
    let plain_id = ext("doi", "10.5555/plain", None);
    assert_eq!(
        to.paper(&plain_id, "10.5555/plain", Some("T"), None)
            .await
            .expect("report"),
        ExternalPaperImport::Undeclared { paper_id: plain }
    );
    assert_eq!(to.footprint().await, before);

    // An identity another kind holds, and a key that names no document.
    let claimed = ext("accession", "EX-9", None);
    to.claim(&claimed, "a claim holds EX-9")
        .await
        .expect("claim");
    for (id, key, says) in [
        (&claimed, "10.5555/new", "kind claim"),
        (&plain_id, "unknown", "placeholder"),
    ] {
        let r = to.paper(id, key, None, None).await;
        assert!(
            matches!(&r, Err(DbError::InvalidData { reason }) if reason.contains(says)),
            "{r:?}"
        );
    }
}

/// A waiting link counts for an import as for every other link writer
/// (migration 417): the importer's own to decide refuses it by id, another
/// group's is passed and a live link is written beside it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_import_meets_a_waiting_link_as_every_writer_does(pool: PgPool) {
    let to = Importer::new(&pool, "k9wait").await;
    let other = Importer::new(&pool, "k9wait-other").await;
    // One relationship with a direction, one without.
    for relationship in ["supports", "contradicts"] {
        for (owner, own) in [(to.group, true), (other.group, false)] {
            let case = format!("{relationship}, own {own}");
            // Public, so the importer reads the other group's link as well.
            let a = fixture::seed_public_claim(&pool, to.agent, &format!("a {case}")).await;
            let b = fixture::seed_public_claim(&pool, to.agent, &format!("b {case}")).await;
            let waiting: Uuid = sqlx::query_scalar(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                    candidate_state) \
                 VALUES ($1, 'claim', $2, 'claim', $3, 'candidate') RETURNING id",
            )
            .bind(a)
            .bind(b)
            .bind(relationship)
            .fetch_one(&pool)
            .await
            .expect("stage a link");
            // The insert trigger derives the owner from the ends.
            let seen: String = sqlx::query_scalar(
                "UPDATE edges SET owner_group_id = $2 WHERE id = $1 RETURNING visibility::text",
            )
            .bind(waiting)
            .bind(owner)
            .fetch_one(&pool)
            .await
            .expect("set the owner");
            assert_eq!(seen, "public", "PREMISE: {case}");

            let id = ext("nanopub", &format!("RA{relationship}{own}"), None);
            let imported = to.edge(&id, (a, relationship, b), None).await;
            if own {
                let refused = imported.expect_err("the importer's own waiting link");
                assert_eq!(refused.waiting_candidate_id(), Some(waiting), "{case}");
            } else {
                let Ok(ExternalEdgeImport::Inserted { edge_id, .. }) = imported else {
                    panic!("{case}: {imported:?}");
                };
                assert_ne!(edge_id, waiting, "{case}");
            }
        }
    }
}

/// The identities a claim declares and those the crosswalk holds for it, each
/// sorted.
async fn identities_of(pool: &PgPool, claim: Uuid) -> (Vec<String>, Vec<String>) {
    let declared = sqlx::query_scalar(
        "SELECT el ->> 'id' FROM claims c, jsonb_array_elements(c.properties -> 'external') el \
          WHERE c.id = $1 ORDER BY 1",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("declared");
    let indexed = sqlx::query_scalar(
        "SELECT external_id FROM external_identifiers WHERE record_id = $1 AND is_current \
          ORDER BY 1",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("crosswalk");
    (declared, indexed)
}

#[sqlx::test(migrations = "../../migrations")]
async fn two_sources_declaring_one_claim_at_once_both_keep_their_identity(pool: PgPool) {
    let to = Importer::new(&pool, "k9both").await;
    let base = ext("nanopub", "RA0", None);
    let ExternalImport::Inserted { claim_id, .. } =
        to.claim(&base, "a shared statement").await.expect("insert")
    else {
        panic!("a new identity inserts");
    };
    let (one, two) = (ext("nanopub", "RA1", None), ext("nanopub", "RA2", None));
    let found = ExternalImport::Inserted {
        claim_id,
        created: false,
    };
    let (open, first) = to
        .claim_open(&one, "a shared statement")
        .await
        .expect("first");
    assert_eq!(first, found);
    let second = to
        .while_open(open, to.claim(&two, "a shared statement"))
        .await;
    assert_eq!(second.expect("second"), found);
    let all: Vec<String> = ["RA0", "RA1", "RA2"].map(String::from).to_vec();
    assert_eq!(
        identities_of(&pool, claim_id).await,
        (all.clone(), all.clone())
    );

    // The first source changes: its record supersedes, and is not a second one.
    let ExternalImport::Superseded { old, new } =
        to.claim(&one, "its next version").await.expect("change")
    else {
        panic!("a declared identity supersedes");
    };
    assert_eq!(old, claim_id);
    assert_eq!(identities_of(&pool, new).await, (all.clone(), all));
}

/// A first import whose content another import is retiring at that moment does
/// not put its identity on the retired claim.
#[sqlx::test(migrations = "../../migrations")]
async fn an_identity_is_not_declared_on_a_claim_being_retired(pool: PgPool) {
    let to = Importer::new(&pool, "k9retiring").await;
    let one = ext("nanopub", "RA1", None);
    to.claim(&one, "version one").await.expect("insert");
    let (open, changed) = to.claim_open(&one, "version two").await.expect("change");
    assert!(matches!(changed, ExternalImport::Superseded { .. }));
    let two = ext("nanopub", "RA2", None);
    let second = to.while_open(open, to.claim(&two, "version one")).await;
    refused_as_retired(second);
    let held: i64 =
        sqlx::query_scalar("SELECT count(*) FROM external_identifiers WHERE external_id = 'RA2'")
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(held, 0, "the refused identity is on no record");
}

/// Two sources declare one claim and both change at once. The one that waited
/// is told that a repeat can succeed, and it does: it replaces what the first
/// one left.
#[sqlx::test(migrations = "../../migrations")]
async fn a_lost_race_between_two_identities_says_that_a_repeat_can_succeed(pool: PgPool) {
    let to = Importer::new(&pool, "k9race").await;
    let (one, two) = (ext("nanopub", "RA1", None), ext("nanopub", "RA2", None));
    for id in [&one, &two] {
        to.claim(id, "a shared statement").await.expect("insert");
    }
    let (open, first) = to.claim_open(&one, "one changed").await.expect("first");
    let ExternalImport::Superseded { new, .. } = first else {
        panic!("changed content supersedes");
    };
    let lost = to.while_open(open, to.claim(&two, "two changed")).await;
    let Err(DbError::Refused {
        kind: RefusalKind::State,
        message,
    }) = &lost
    else {
        panic!("the second import finds the claim replaced: {lost:?}");
    };
    assert!(message.contains("import it again"), "{message}");
    assert_eq!(to.current(&two).await, new, "the lost import wrote nothing");
    assert!(
        matches!(
            to.claim(&two, "two changed").await,
            Ok(ExternalImport::Superseded { old, .. }) if old == new
        ),
        "the repeat replaces what the first import left"
    );
}

/// Only another write makes an import repeatable: one refused after it has
/// retired the holder itself keeps its own refusal (here by a stand-in trigger
/// on each edge the act writes).
#[sqlx::test(migrations = "../../migrations")]
async fn a_refusal_no_other_write_caused_keeps_its_own_text(pool: PgPool) {
    let to = Importer::new(&pool, "k9own").await;
    let id = ext("nanopub", "RA1", None);
    to.claim(&id, "one").await.expect("insert");
    let before = to.footprint().await;

    sqlx::raw_sql(
        "CREATE FUNCTION public.zz_stand_in() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN RAISE EXCEPTION 'LNK01: stand-in refusal' USING ERRCODE = '42501'; END $$",
    )
    .execute(&pool)
    .await
    .expect("function");
    for relationship in ["supersedes", "AUTHORED"] {
        sqlx::raw_sql(&format!(
            "CREATE TRIGGER zz_stand_in BEFORE INSERT ON edges FOR EACH ROW \
             WHEN (NEW.relationship = '{relationship}') \
             EXECUTE FUNCTION public.zz_stand_in()"
        ))
        .execute(&pool)
        .await
        .expect("trigger");
        let out = to.claim(&id, "two").await;
        let Err(DbError::Refused { message, .. }) = &out else {
            panic!("the act's own refusal: {out:?}");
        };
        assert!(message.contains("stand-in refusal"), "{message}");
        assert!(!message.contains("import it again"), "{message}");
        sqlx::raw_sql("DROP TRIGGER zz_stand_in ON edges")
            .execute(&pool)
            .await
            .expect("drop trigger");
    }
    assert_eq!(to.footprint().await, before, "a refused import wrote");
}

/// `agent`'s re-assertions of `claim`: the identity each one names.
async fn reassertions(pool: &PgPool, agent: Uuid, claim: Uuid) -> Vec<Value> {
    sqlx::query_scalar(
        "SELECT properties -> 'source_identity' FROM edges \
          WHERE source_type = 'agent' AND source_id = $1 AND target_type = 'claim' \
            AND target_id = $2 AND relationship = 'CORROBORATED' \
          ORDER BY properties -> 'source_identity' ->> 'id'",
    )
    .bind(agent)
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("reassertions")
}

/// The first import of a text another group published answers that claim. The
/// claim, its owner, its author and its identities stay as they are; a public
/// import leaves the importer's own record of what its source states, once per
/// identity, and one kept to a group leaves none, since that record is public.
#[sqlx::test(migrations = "../../migrations")]
async fn a_text_another_group_published_is_accepted_as_that_claim(pool: PgPool) {
    let author = Importer::new(&pool, "k9author").await;
    let to = Importer::new(&pool, "k9importer").await;
    let public = TenancyDecl::public(to.group);
    let text = "a published statement";
    let ExternalImport::Inserted { claim_id, .. } = author
        .claim_in(
            TenancyDecl::public(author.group),
            &ext("nanopub", "RAauthor", None),
            text,
        )
        .await
        .expect("publish")
    else {
        panic!("a new identity inserts");
    };
    let row = || async {
        sqlx::query_scalar::<_, String>("SELECT c::text FROM claims c WHERE id = $1")
            .bind(claim_id)
            .fetch_one(&pool)
            .await
            .expect("claim")
    };
    let before = row().await;
    let known = ExternalImport::Undeclared { claim_id };

    // Kept to the importer's group: nothing is written.
    let quiet = to.footprint().await;
    let id = ext("nanopub", "RAquiet", None);
    assert_eq!(to.claim(&id, text).await.expect("group import"), known);
    assert_eq!(
        to.footprint().await,
        quiet,
        "a group import leaves no trace"
    );

    let (one, two) = (
        ext("nanopub", "RA1", Some("1")),
        ext("nanopub", "RA2", None),
    );
    for id in [&one, &two] {
        let out = to.claim_in(public, id, text).await.expect("public import");
        assert_eq!(out, known);
    }
    assert_eq!(
        reassertions(&pool, to.agent, claim_id).await,
        [one.to_json(), two.to_json()],
        "one record per identity, from the importer"
    );
    assert_eq!(row().await, before, "the other group's claim is untouched");
    let credited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship <> 'CORROBORATED'",
    )
    .bind(to.agent)
    .bind(claim_id)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(credited, 0, "a re-assertion is no authorship");

    // The same source again, also at a later version: nothing more is written.
    let settled = to.footprint().await;
    for id in [&one, &ext("nanopub", "RA1", Some("2")), &two] {
        let out = to.claim_in(public, id, text).await.expect("re-import");
        assert_eq!(out, known);
    }
    assert_eq!(to.footprint().await, settled, "a re-import is a no-op");

    // Once the source says something of its own, that is the importer's claim.
    let ExternalImport::Inserted {
        claim_id: own,
        created: true,
    } = to
        .claim_in(public, &one, "its own next statement")
        .await
        .expect("change")
    else {
        panic!("a text nobody has is inserted");
    };
    let credit: (Uuid, Uuid) =
        sqlx::query_as("SELECT agent_id, owner_group_id FROM claims WHERE id = $1")
            .bind(own)
            .fetch_one(&pool)
            .await
            .expect("own claim");
    assert_eq!(credit, (to.agent, to.group));
}

/// The record of a re-assertion is kept once per importer, scheme and id, and
/// a retracted one does not count.
#[sqlx::test(migrations = "../../migrations")]
async fn each_importer_and_identity_has_its_own_record(pool: PgPool) {
    let author = Importer::new(&pool, "k9source").await;
    let (first, second) = (
        Importer::new(&pool, "k9first").await,
        Importer::new(&pool, "k9second").await,
    );
    let text = "a published statement";
    let ExternalImport::Inserted { claim_id, .. } = author
        .claim_in(
            TenancyDecl::public(author.group),
            &ext("nanopub", "RAauthor", None),
            text,
        )
        .await
        .expect("publish")
    else {
        panic!("a new identity inserts");
    };
    let id = ext("nanopub", "RA1", None);
    let same_id_elsewhere = ext("wikidata", "RA1", None);
    for (who, ext) in [
        (&first, &id),
        (&second, &id),
        (&first, &same_id_elsewhere),
        (&first, &id),
    ] {
        let out = who
            .claim_in(TenancyDecl::public(who.group), ext, text)
            .await
            .expect("import");
        assert_eq!(out, ExternalImport::Undeclared { claim_id });
    }
    assert_eq!(
        reassertions(&pool, second.agent, claim_id).await,
        [id.to_json()],
        "another importer's record is not this one's"
    );
    let mut kept = reassertions(&pool, first.agent, claim_id).await;
    kept.sort_by_key(ToString::to_string);
    let mut expected = [id.to_json(), same_id_elsewhere.to_json()];
    expected.sort_by_key(ToString::to_string);
    assert_eq!(kept, expected, "one record per scheme and id");

    let retracted = sqlx::query(
        "UPDATE edges SET valid_to = now() \
          WHERE source_id = $1 AND target_id = $2 AND relationship = 'CORROBORATED'",
    )
    .bind(second.agent)
    .bind(claim_id)
    .execute(&pool)
    .await
    .expect("retract");
    assert_eq!(retracted.rows_affected(), 1);
    for _ in 0..2 {
        second
            .claim_in(TenancyDecl::public(second.group), &id, text)
            .await
            .expect("import again");
        assert_eq!(
            reassertions(&pool, second.agent, claim_id).await.len(),
            2,
            "a retracted record is written anew, once"
        );
    }
}

/// An owner group the importer may not write in: one answer, whatever that
/// group or another one holds, whether the group exists, and whether the
/// importer reads it. Nothing is written.
#[sqlx::test(migrations = "../../migrations")]
async fn an_owner_group_the_importer_may_not_write_in_is_refused_alike(pool: PgPool) {
    let owner = Importer::new(&pool, "k9owner").await;
    let outsider = Importer::new(&pool, "k9outsider").await;
    let reader = Importer::new(&pool, "k9teamreader").await;
    fixture::make_human_operator(&pool, owner.agent).await;
    fixture::make_human_operator(&pool, reader.agent).await;
    let team = fixture::verb_team_group(&pool, "k9owner-team", owner.agent).await;
    fixture::verb_team_group_add(&pool, team, reader.agent, "reader").await;
    let id = ext("nanopub", "RAheld", None);
    for (decl, id, text) in [
        (TenancyDecl::group(team), &id, "held in the team"),
        (
            TenancyDecl::public(owner.group),
            &ext("nanopub", "RApublic", None),
            "published by another group",
        ),
    ] {
        owner.claim_in(decl, id, text).await.expect("stored");
    }

    let before = outsider.footprint().await;
    for who in [&outsider, &reader] {
        for group in [team, Uuid::new_v4()] {
            for decl in [TenancyDecl::public(group), TenancyDecl::group(group)] {
                for text in [
                    "nobody has this",
                    "held in the team",
                    "published by another group",
                ] {
                    let out = who.claim_in(decl, &id, text).await;
                    let Err(DbError::Refused {
                        kind: RefusalKind::Authority,
                        message,
                    }) = &out
                    else {
                        panic!("{text}: {out:?}");
                    };
                    assert_eq!(
                        message,
                        "this session may not write in the owner group the import names; \
                         nothing was looked up or written"
                    );
                }
            }
        }
    }
    assert_eq!(outsider.footprint().await, before, "a refused import wrote");
}

/// A text another group keeps to itself: an importer outside it is answered as
/// if nobody had the text, and one who reads that group is told where it is,
/// without a word on who wrote it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_text_another_group_keeps_private_is_not_disclosed(pool: PgPool) {
    let owner = Importer::new(&pool, "k9private").await;
    let stranger = Importer::new(&pool, "k9stranger").await;
    let reader = Importer::new(&pool, "k9reader").await;
    fixture::make_human_operator(&pool, owner.agent).await;
    fixture::make_human_operator(&pool, reader.agent).await;
    let team = fixture::verb_team_group(&pool, "k9private-team", owner.agent).await;
    fixture::verb_team_group_add(&pool, team, reader.agent, "reader").await;

    for (n, public) in [(0, false), (1, true)] {
        let text = format!("a private statement {n}");
        // Through the importer: the seeding fixtures store no real content hash,
        // so no write would find their row.
        let kept = ext("nanopub", &format!("RAkept{n}"), None);
        let Ok(ExternalImport::Inserted { claim_id: held, .. }) =
            owner.claim_in(TenancyDecl::group(team), &kept, &text).await
        else {
            panic!("the owning team stores its private claim");
        };
        let decl = |who: &Importer| match public {
            true => TenancyDecl::public(who.group),
            false => TenancyDecl::group(who.group),
        };
        let id = ext("nanopub", &format!("RA{n}"), None);
        let out = stranger.claim_in(decl(&stranger), &id, &text).await;
        assert!(
            matches!(&out, Ok(ExternalImport::Inserted { claim_id, created: true }) if *claim_id != held),
            "{out:?}"
        );
        if public {
            continue;
        }
        let out = reader.claim_in(decl(&reader), &id, &text).await;
        let Err(DbError::InvalidData { reason }) = &out else {
            panic!("another group's private claim takes no identity: {out:?}");
        };
        assert!(reason.contains("another owner group"), "{reason}");
        assert!(!reason.contains("agent"), "{reason}");
    }
}

/// The second of two imports of one identity starts from what the first one
/// left, for every kind: a changed record supersedes, the same one is a no-op.
#[sqlx::test(migrations = "../../migrations")]
async fn imports_of_one_identity_wait_for_each_other(pool: PgPool) {
    let to = Importer::new(&pool, "k9wait").await;
    let id = ext("nanopub", "RAclaim", None);
    let (open, first) = to.claim_open(&id, "version one").await.expect("first");
    let ExternalImport::Inserted { claim_id, .. } = first else {
        panic!("a new identity inserts");
    };
    let second = to.while_open(open, to.claim(&id, "version two")).await;
    assert!(
        matches!(second, Ok(ExternalImport::Superseded { old, .. }) if old == claim_id),
        "{second:?}"
    );

    let a = fixture::seed_group_claim(&pool, to.agent, to.group, "end a").await;
    let b = fixture::seed_group_claim(&pool, to.agent, to.group, "end b").await;
    let id = ext("nanopub", "RAedge", None);
    let (open, first) = to
        .edge_open(None, to.group, &id, (a, "supports", b), None)
        .await
        .expect("first");
    let ExternalEdgeImport::Inserted { edge_id } = first else {
        panic!("a new identity inserts");
    };
    let second = to
        .while_open(open, to.edge(&id, (a, "refines", b), None))
        .await;
    assert!(
        matches!(second, Ok(ExternalEdgeImport::Superseded { old, .. }) if old == edge_id),
        "{second:?}"
    );

    let id = ext("doi", "10.5555/wait", None);
    let group = TenancyDecl::group(to.group);
    let (open, first) = to
        .paper_open(group, &id, "10.5555/wait", Some("T"), None)
        .await
        .expect("first");
    let ExternalPaperImport::Inserted { paper_id } = first else {
        panic!("a new identity inserts");
    };
    // Another spelling, so that only the identity brings the two together.
    let second = to
        .while_open(open, to.paper(&id, "10.5555/WAIT", Some("T"), None))
        .await;
    assert!(
        matches!(second, Ok(ExternalPaperImport::Unchanged { paper_id: p }) if p == paper_id),
        "{second:?}"
    );
}

async fn in_force(pool: &PgPool, edge: Uuid) -> bool {
    sqlx::query_scalar("SELECT valid_to IS NULL FROM edges WHERE id = $1")
        .bind(edge)
        .fetch_one(pool)
        .await
        .expect("edge")
}

/// The link the source now states is already in force as another edge: the
/// identity's old edge is retracted all the same, once, and named.
#[sqlx::test(migrations = "../../migrations")]
async fn a_changed_link_never_leaves_its_old_edge_in_force(pool: PgPool) {
    let to = Importer::new(&pool, "k9stale").await;
    let a = fixture::seed_group_claim(&pool, to.agent, to.group, "end a").await;
    let b = fixture::seed_group_claim(&pool, to.agent, to.group, "end b").await;
    let other = fixture::seed_edge(&pool, a, b).await;
    let id = ext("nanopub", "RAstale", None);
    let ExternalEdgeImport::Inserted { edge_id: refuting } =
        to.edge(&id, (a, "refutes", b), None).await.expect("insert")
    else {
        panic!("a new identity inserts");
    };
    // The relationship changed to the one `other` states.
    let link = (a, "supports", b);
    assert_eq!(
        to.edge(&id, link, None).await.expect("change"),
        ExternalEdgeImport::Undeclared {
            edge_id: other,
            retracted: Some(refuting)
        }
    );
    assert!(!in_force(&pool, refuting).await);
    assert!(in_force(&pool, other).await);
    let before = to.footprint().await;
    assert_eq!(
        to.edge(&id, link, None).await.expect("repeat"),
        ExternalEdgeImport::Undeclared {
            edge_id: other,
            retracted: None
        }
    );
    assert_eq!(to.footprint().await, before, "a re-import writes nothing");
    // The other edge is withdrawn: the import states the link itself.
    sqlx::query("UPDATE edges SET valid_to = now() WHERE id = $1")
        .bind(other)
        .execute(&pool)
        .await
        .expect("withdraw");
    assert!(matches!(
        to.edge(&id, link, None).await.expect("insert"),
        ExternalEdgeImport::Inserted { .. }
    ));

    // An end was superseded, and its successor already has the link.
    let (one, link_id) = (ext("nanopub", "RAone", None), ext("nanopub", "RAof", None));
    let ExternalImport::Inserted { claim_id: old, .. } =
        to.claim(&one, "version one").await.expect("insert")
    else {
        panic!("a new identity inserts");
    };
    let ExternalEdgeImport::Inserted { edge_id: stale } = to
        .edge(&link_id, (old, "supports", b), None)
        .await
        .expect("insert")
    else {
        panic!("a new identity inserts");
    };
    let ExternalImport::Superseded { new, .. } =
        to.claim(&one, "version two").await.expect("change")
    else {
        panic!("changed content supersedes");
    };
    let present = fixture::seed_edge(&pool, new, b).await;
    assert!(in_force(&pool, stale).await, "CALIBRATION");
    assert_eq!(
        to.edge(&link_id, (new, "supports", b), None)
            .await
            .expect("follow"),
        ExternalEdgeImport::Undeclared {
            edge_id: present,
            retracted: Some(stale)
        }
    );
    assert!(!in_force(&pool, stale).await);
    let before = to.footprint().await;
    assert_eq!(
        to.edge(&link_id, (new, "supports", b), None)
            .await
            .expect("repeat"),
        ExternalEdgeImport::Undeclared {
            edge_id: present,
            retracted: None
        }
    );
    assert_eq!(to.footprint().await, before, "a re-import writes nothing");
}

/// An edge import and the cascade that moves the same edge onto its claim's
/// successor take the link lock first, both: whichever has it finishes, and
/// the other sees what it left.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_import_and_the_edge_cascade_lock_in_one_order(pool: PgPool) {
    let to = Importer::new(&pool, "k9order").await;
    let statement = ext("nanopub", "RAend", None);
    let ExternalImport::Inserted { claim_id: old, .. } =
        to.claim(&statement, "version one").await.expect("insert")
    else {
        panic!("a new identity inserts");
    };
    let b = fixture::seed_group_claim(&pool, to.agent, to.group, "end b").await;
    let link = ext("nanopub", "RAlink", None);
    let ExternalEdgeImport::Inserted { edge_id } = to
        .edge(&link, (old, "supports", b), None)
        .await
        .expect("insert")
    else {
        panic!("a new identity inserts");
    };
    let ExternalImport::Superseded { new, .. } =
        to.claim(&statement, "version two").await.expect("change")
    else {
        panic!("changed content supersedes");
    };

    // The cascade's own first lock (`EdgeRepository::
    // lock_link_endpoint_for_repoint`), taken here so that the import meets it
    // before the cascade reaches the edge.
    let mut cascade = pool.begin().await.expect("begin");
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtext('epigraph.link_endpoint'), hashtext($1::uuid::text))",
    )
    .bind(new)
    .execute(&mut *cascade)
    .await
    .expect("link lock");
    let rest = async {
        to.wait_for_a_lock_wait().await;
        ClaimRepository::migrate_superseded_edges_conn(&mut cascade, old, new)
            .await
            .expect("the cascade finishes");
        cascade.commit().await.expect("commit");
    };
    let ((), imported) = tokio::join!(rest, to.edge(&link, (new, "supports", b), None));
    assert_eq!(
        imported.expect("the import finishes"),
        ExternalEdgeImport::Unchanged { edge_id },
        "the cascade moved the edge to where the source now states it"
    );
    assert!(in_force(&pool, edge_id).await);
}

async fn plain_paper(pool: &PgPool, key: &str, visibility: &str, group: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO papers (doi, visibility, owner_group_id) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(key)
    .bind(visibility)
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("plain paper")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_paper_is_found_whatever_letter_case_its_doi_is_stored_in(pool: PgPool) {
    let to = Importer::new(&pool, "k9case").await;
    let other = Importer::new(&pool, "k9case-other").await;
    for (stored, imported) in [
        ("10.5555/AbC", "10.5555/abc"),
        ("https://doi.org/10.5555/DeF", "10.5555/dEf"),
        ("10.5555/ghi", "HTTPS://DOI.ORG/10.5555/GHI"),
        ("10.6/AbC", "10.6/abc"),
        ("10.6/dEf", "https://doi.org/10.6/def"),
        ("https://doi.org/10.6/GhI", "10.6/ghi"),
    ] {
        let paper_id = plain_paper(&pool, stored, "group", to.group).await;
        let before = to.footprint().await;
        let id = ext("accession", stored, None);
        assert_eq!(
            to.paper(&id, imported, Some("T"), None)
                .await
                .expect("report"),
            ExternalPaperImport::Undeclared { paper_id },
            "{stored} imported as {imported}"
        );
        assert_eq!(to.footprint().await, before, "{stored}: nothing written");
        // Another owner group has no such paper, and learns of none.
        assert!(matches!(
            other
                .paper(&id, imported, Some("T"), None)
                .await
                .expect("insert"),
            ExternalPaperImport::Inserted { .. }
        ));
    }
    // Letter case matters in a key that is no DOI, and outside ASCII.
    for (stored, imported) in [
        ("urn:doc:AbC", "urn:doc:abc"),
        ("10.5555/\u{c9}", "10.5555/\u{e9}"),
    ] {
        plain_paper(&pool, stored, "group", to.group).await;
        let r = to
            .paper(&ext("accession", stored, None), imported, None, None)
            .await;
        assert!(
            matches!(r, Ok(ExternalPaperImport::Inserted { .. })),
            "{stored}: {r:?}"
        );
    }
}

/// A missing title or journal is filled by a writer of the paper's owner group
/// only; anyone else who reads the paper is told, and nothing is written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_paper_is_filled_only_by_a_writer_of_its_group(pool: PgPool) {
    let owner = Importer::new(&pool, "k9fill").await;
    let mut reader = Importer::new(&pool, "k9fill-reader").await;
    let stranger = Importer::new(&pool, "k9fill-stranger").await;
    fixture::make_human_operator(&pool, owner.agent).await;
    fixture::make_human_operator(&pool, reader.agent).await;
    let team = fixture::verb_team_group(&pool, "k9fill-team", owner.agent).await;
    fixture::verb_team_group_add(&pool, team, reader.agent, "reader").await;
    reader.group = team;
    let owner = Importer {
        group: team,
        ..owner
    };

    for (who, visibility, doi) in [
        (&reader, "group", "10.5555/fill-group"),
        (&reader, "public", "10.5555/fill-public"),
        (&stranger, "public", "10.5555/fill-stranger"),
    ] {
        let decl = |group| match visibility {
            "public" => TenancyDecl::public(group),
            _ => TenancyDecl::group(group),
        };
        let id = ext("doi", doi, None);
        let (tx, first) = owner
            .paper_open(decl(team), &id, doi, Some("T"), None)
            .await
            .expect("insert");
        tx.commit().await.expect("commit");
        let ExternalPaperImport::Inserted { paper_id } = first else {
            panic!("a new document inserts: {first:?}");
        };
        let before = owner.footprint().await;
        let (tx, r) = who
            .paper_open(decl(who.group), &id, doi, Some("T"), Some("J. Ex."))
            .await
            .expect("report");
        tx.commit().await.expect("commit");
        assert_eq!(r, ExternalPaperImport::NotFilled { paper_id }, "{doi}");
        assert_eq!(owner.footprint().await, before, "{doi}: nothing written");
        // With nothing to fill there is nothing to refuse.
        let (tx, r) = who
            .paper_open(decl(who.group), &id, doi, Some("T"), None)
            .await
            .expect("no-op");
        tx.commit().await.expect("commit");
        assert_eq!(r, ExternalPaperImport::Unchanged { paper_id }, "{doi}");

        let (tx, r) = owner
            .paper_open(decl(team), &id, doi, Some("T"), Some("J. Ex."))
            .await
            .expect("fill");
        tx.commit().await.expect("commit");
        assert_eq!(r, ExternalPaperImport::Filled { paper_id }, "{doi}");
    }
}

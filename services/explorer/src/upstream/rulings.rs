//! Upstream DTOs and typed calls for the Rulings Docket read API (backlog
//! f717ae8c, shared docket contract section (f)):
//!
//! - `GET /api/v1/rulings/docket?status=&label=&limit=&after=` -> one page of
//!   [`DocketItem`]s, `{"items": [...], "next_cursor": ...}`;
//! - `GET /api/v1/rulings/docket/{item_id}` -> [`DocketItemDetail`], one item
//!   with every ruling and every dossier version the viewer can read;
//! - `GET /api/v1/rulings/clusters?status=` -> the `graph_conflict` items
//!   grouped by their dossier's `cluster`.
//!
//! Every read is viewer-scoped upstream: a viewer outside the team that owns
//! the dossiers and rulings simply gets none. The Explorer only reads here;
//! recording a ruling is a separate write route it does not call.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{Api, UpstreamError};

/// The docket route's `limit` ceiling.
pub const MAX_DOCKET_LIMIT: u32 = 100;
/// Longest cursor forwarded upstream.
pub const MAX_CURSOR_LEN: usize = 256;

/// A docket tab: the contract's `status` filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocketStatus {
    Open,
    Ruled,
    Moot,
    Resolved,
    All,
}

impl DocketStatus {
    pub const TABS: [DocketStatus; 5] = [
        DocketStatus::Open,
        DocketStatus::Ruled,
        DocketStatus::Moot,
        DocketStatus::Resolved,
        DocketStatus::All,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            DocketStatus::Open => "open",
            DocketStatus::Ruled => "ruled",
            DocketStatus::Moot => "moot",
            DocketStatus::Resolved => "resolved",
            DocketStatus::All => "all",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            DocketStatus::Open => "Open",
            DocketStatus::Ruled => "Ruled",
            DocketStatus::Moot => "Moot",
            DocketStatus::Resolved => "Resolved",
            DocketStatus::All => "All",
        }
    }

    /// Only the contract's five values; anything else is `None`.
    pub fn parse(raw: &str) -> Option<Self> {
        Self::TABS.into_iter().find(|s| s.as_str() == raw.trim())
    }
}

/// The contract's docket labels: an item carries ANY of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocketLabel {
    Decision,
    DecisionNeeded,
    GraphConflict,
}

impl DocketLabel {
    pub const ALL: [DocketLabel; 3] = [
        DocketLabel::Decision,
        DocketLabel::DecisionNeeded,
        DocketLabel::GraphConflict,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            DocketLabel::Decision => "decision",
            DocketLabel::DecisionNeeded => "decision-needed",
            DocketLabel::GraphConflict => "graph_conflict",
        }
    }

    /// Only the contract's three labels; anything else is `None`.
    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|l| l.as_str() == raw.trim())
    }
}

/// One docket page: `{"items": [...], "next_cursor": ...}`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct DocketPage {
    #[serde(default)]
    pub items: Vec<DocketItem>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

/// One docket item, as the API's docket predicate selects it (`epigraph-api`
/// `routes/rulings_docket.rs`), with its newest dossier and current ruling.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct DocketItem {
    pub item_id: Uuid,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub agent_id: Option<Uuid>,
    #[serde(default)]
    pub created_at: Option<String>,
    /// `open`, `ruled` or `moot`.
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub dossier_claim_id: Option<Uuid>,
    #[serde(default)]
    pub dossier: Option<Dossier>,
    #[serde(default)]
    pub current_ruling: Option<Ruling>,
    #[serde(default)]
    pub ruling_count: u64,
}

/// One `operator-ruling` claim on an item.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct Ruling {
    pub claim_id: Uuid,
    pub item_id: Uuid,
    #[serde(default)]
    pub choice: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub ruled_at: Option<String>,
    #[serde(default)]
    pub author_agent_id: Option<Uuid>,
    #[serde(default)]
    pub owner_group_id: Option<Uuid>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub is_current: bool,
}

/// A dossier: the `properties.dossier` object of a `ruling-dossier` claim.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct Dossier {
    #[serde(default)]
    pub item_id: Option<Uuid>,
    #[serde(default)]
    pub question: String,
    #[serde(default)]
    pub background: String,
    #[serde(default)]
    pub options: Vec<DossierOption>,
    #[serde(default)]
    pub recommendation: Option<Recommendation>,
    #[serde(default)]
    pub cluster: Option<String>,
    /// What rides on the decision; absent on dossiers filed without it.
    #[serde(default)]
    pub stakes: Option<String>,
    /// The evidence the dossier cites; empty on dossiers filed without it.
    #[serde(default)]
    pub context: Vec<DossierContext>,
}

/// One evidence entry of a dossier's `context`. `claim_id` is kept as text
/// and parsed where it is linked, so one malformed id cannot fail the page.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct DossierContext {
    #[serde(default)]
    pub kind: String,
    #[serde(default, rename = "ref")]
    pub reference: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub excerpt: String,
    #[serde(default)]
    pub why: String,
    #[serde(default)]
    pub claim_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct DossierOption {
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub consequence: String,
    #[serde(default)]
    pub effort: String,
    #[serde(default)]
    pub follow_up: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct Recommendation {
    #[serde(default)]
    pub option_key: String,
    #[serde(default)]
    pub rationale: String,
}

/// `GET /rulings/docket/{item_id}`: the item, every ruling (newest first,
/// current first) and every dossier version (newest first).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct DocketItemDetail {
    pub item: DocketItem,
    #[serde(default)]
    pub rulings: Vec<Ruling>,
    #[serde(default)]
    pub dossiers: Vec<DossierVersion>,
}

/// One `ruling-dossier` claim of an item.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct DossierVersion {
    pub claim_id: Uuid,
    #[serde(default)]
    pub created_at: Option<String>,
    pub dossier: Dossier,
}

/// `GET /rulings/clusters`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct ClustersResponse {
    #[serde(default)]
    pub clusters: Vec<DocketCluster>,
}

/// One conflict cluster: its dossiers' shared `cluster` string, or the item
/// id of a singleton.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct DocketCluster {
    #[serde(default)]
    pub cluster: String,
    #[serde(default)]
    pub items: Vec<DocketItem>,
}

/// A cursor safe to forward: printable ASCII without spaces, bounded. The
/// token is opaque (only the route reads it) and travels percent-encoded in
/// both directions, so this only drops what is plainly not a token; the page
/// then starts from the newest item.
#[must_use]
pub fn sane_cursor(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|c| {
        !c.is_empty() && c.len() <= MAX_CURSOR_LEN && c.bytes().all(|b| b.is_ascii_graphic())
    })
}

impl Api<'_> {
    /// `GET /api/v1/rulings/docket`: one page of docket items in a tab,
    /// optionally narrowed to one docket label.
    pub async fn rulings_docket(
        &self,
        status: DocketStatus,
        label: Option<DocketLabel>,
        after: Option<&str>,
        limit: u32,
    ) -> Result<DocketPage, UpstreamError> {
        #[derive(Serialize)]
        struct Q<'a> {
            status: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            label: Option<&'static str>,
            limit: u32,
            #[serde(skip_serializing_if = "Option::is_none")]
            after: Option<&'a str>,
        }
        let q = Q {
            status: status.as_str(),
            label: label.map(DocketLabel::as_str),
            limit: limit.clamp(1, MAX_DOCKET_LIMIT),
            after: sane_cursor(after),
        };
        self.get_query("/api/v1/rulings/docket", &q).await
    }

    /// `GET /api/v1/rulings/docket/{item_id}`: one item with its full
    /// ruling and dossier history.
    pub async fn rulings_docket_item(&self, item: Uuid) -> Result<DocketItemDetail, UpstreamError> {
        self.get(&format!("/api/v1/rulings/docket/{item}")).await
    }

    /// `GET /api/v1/rulings/clusters?status=`: conflict clusters in a tab.
    pub async fn rulings_clusters(
        &self,
        status: DocketStatus,
    ) -> Result<ClustersResponse, UpstreamError> {
        #[derive(Serialize)]
        struct Q {
            status: &'static str,
        }
        self.get_query(
            "/api/v1/rulings/clusters",
            &Q {
                status: status.as_str(),
            },
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_contracts_statuses_and_labels_parse() {
        for s in DocketStatus::TABS {
            assert_eq!(DocketStatus::parse(s.as_str()), Some(s));
        }
        assert_eq!(DocketStatus::parse("Open"), None);
        assert_eq!(DocketStatus::parse("open&x=1"), None);
        for l in DocketLabel::ALL {
            assert_eq!(DocketLabel::parse(l.as_str()), Some(l));
        }
        assert_eq!(DocketLabel::parse("operator-ruling"), None);
        assert_eq!(DocketLabel::parse(""), None);
    }

    #[test]
    fn a_cursor_is_printable_ascii_and_bounded() {
        let token = "c1.1790000000000000.0f1e2d3c4b5a69788796a5b4c3d2e1f0";
        assert_eq!(sane_cursor(Some(token)), Some(token));
        assert_eq!(sane_cursor(Some("YWJj+/=")), Some("YWJj+/="));
        assert_eq!(sane_cursor(Some("  ")), None);
        assert_eq!(sane_cursor(None), None);
        assert_eq!(sane_cursor(Some("a b")), None);
        assert_eq!(sane_cursor(Some("a\nb")), None);
        assert_eq!(sane_cursor(Some("é")), None);
        assert_eq!(sane_cursor(Some(&"a".repeat(257))), None);
    }

    /// The contract's own shapes decode, nulls included.
    #[test]
    fn contract_shaped_bodies_decode() {
        let item = serde_json::json!({
            "item_id": "1a1a1a1a-0000-4c4b-9a52-3f0d1e2c7a10",
            "content": "x", "labels": ["decision"],
            "agent_id": "a9e7c1d2-0001-4c4b-9a52-3f0d1e2c7a10",
            "created_at": "2026-11-30T12:00:00Z", "status": "open",
            "dossier_claim_id": null, "dossier": null, "current_ruling": null,
            "ruling_count": 0
        });
        let page: DocketPage = serde_json::from_value(
            serde_json::json!({"items": [item.clone()], "next_cursor": null}),
        )
        .unwrap();
        assert_eq!(page.items.len(), 1);
        assert!(page.items[0].dossier.is_none());
        let detail: DocketItemDetail = serde_json::from_value(
            serde_json::json!({"item": item, "rulings": [], "dossiers": []}),
        )
        .unwrap();
        assert_eq!(detail.item.status, "open");
    }
}

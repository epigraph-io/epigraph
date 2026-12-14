use super::{HybridCandidates, HybridPageRow};

fn row(matched_count: i64, pool_saturated: bool) -> HybridPageRow {
    HybridPageRow {
        dense_count: 3,
        matched_count,
        pool_saturated,
        claim_id: None,
        rrf_score: None,
        dense_similarity: None,
        in_lexical: None,
    }
}

/// Backlog 8c511f13 with 28b79b1e's residual: when the exact retry times
/// out, the dense leg is the iterative first pass, which
/// `hnsw.max_scan_tuples` may have cut short even though it holds fewer
/// rows than the pool and its own SQL therefore reported "not saturated".
/// The count must then read as a lower bound. No integration test can
/// force the 3 s timeout deterministically, so the decision is a pure
/// function that `search_hybrid_page_conn` calls and this test pins.
#[test]
fn a_fallen_back_dense_retry_marks_the_pool_saturated() {
    assert_eq!(
        HybridCandidates::from_statement(Some(&row(7, false)), true),
        HybridCandidates {
            matched: 7,
            pool_saturated: true
        }
    );
    assert_eq!(
        HybridCandidates::from_statement(None, true),
        HybridCandidates {
            matched: 0,
            pool_saturated: true
        },
        "an empty fallen-back page is still a truncated count"
    );
}

#[test]
fn a_completed_statement_reports_its_own_counts() {
    assert_eq!(
        HybridCandidates::from_statement(Some(&row(7, false)), false),
        HybridCandidates {
            matched: 7,
            pool_saturated: false
        }
    );
    assert_eq!(
        HybridCandidates::from_statement(Some(&row(50, true)), false),
        HybridCandidates {
            matched: 50,
            pool_saturated: true
        }
    );
    assert_eq!(
        HybridCandidates::from_statement(None, false),
        HybridCandidates {
            matched: 0,
            pool_saturated: false
        }
    );
}

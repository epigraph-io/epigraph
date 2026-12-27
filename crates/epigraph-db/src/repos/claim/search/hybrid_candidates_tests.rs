use super::{ClaimEmbeddingHit, EmbeddingPage, HybridCandidates, HybridPageRow};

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

fn page(similarities: &[f64], exact_retry_timed_out: bool) -> EmbeddingPage {
    EmbeddingPage {
        hits: similarities
            .iter()
            .map(|&similarity| ClaimEmbeddingHit {
                claim_id: uuid::Uuid::new_v4(),
                similarity,
            })
            .collect(),
        exact_retry_timed_out,
    }
}

/// The dense-only page counts by the dense-leg rule: the floor is inclusive,
/// NaN is below it, and a full page saturates only when its farthest row still
/// clears the floor.
#[test]
fn an_embedding_page_counts_by_the_dense_leg_rule() {
    let count = |p: EmbeddingPage, pool: i64| {
        let c = p.candidates(pool, 0.40);
        (c.matched, c.pool_saturated)
    };
    assert_eq!(count(page(&[0.9, 0.40, 0.39], false), 10), (2, false));
    assert_eq!(count(page(&[0.9, 0.40, 0.39], false), 3), (2, false));
    assert_eq!(count(page(&[0.9, 0.40], false), 2), (2, true));
    assert_eq!(count(page(&[0.9, f64::NAN], false), 2), (1, false));
    assert_eq!(count(page(&[], false), 10), (0, false));
}

/// As for the hybrid dense leg: a timed-out exact retry leaves a page that may
/// be missing rows, so the count is a lower bound whatever the page holds.
#[test]
fn a_timed_out_retry_marks_the_embedding_page_saturated() {
    for sims in [&[0.9, 0.2][..], &[][..]] {
        assert!(page(sims, true).candidates(10, 0.40).pool_saturated);
    }
}

//! LLM prompt construction and response parsing for the bridge reranker.
//!
//! Moved here from `bin/rerank_bridges.rs` so the same prompt logic is
//! reused by both the original global-join CLI and the new candidates-table
//! library entry point.

use crate::enrichment::llm_client::typed_answer;
use crate::rerank::candidates::{
    CandidatePair, DiscardReason, DiscardedEntry, ValidationResult, VALID_RELATIONSHIPS,
};

/// Build the validation prompt for a batch of candidate pairs.
pub(crate) fn build_validation_prompt(pairs: &[CandidatePair]) -> String {
    let mut pairs_text = String::new();
    for (i, pair) in pairs.iter().enumerate() {
        let src_doi = pair.source_doi.as_deref().unwrap_or("unknown");
        let tgt_doi = pair.target_doi.as_deref().unwrap_or("unknown");
        // Truncate content to keep prompt manageable
        let src = truncate(&pair.source_content, 300);
        let tgt = truncate(&pair.target_content, 300);
        pairs_text.push_str(&format!(
            "Pair {i} (cosine similarity: {:.4}):\n  Source [{src_doi}]: \"{src}\"\n  Target [{tgt_doi}]: \"{tgt}\"\n\n",
            pair.similarity
        ));
    }

    format!(
        r#"You are a scientific relationship validator for an epistemic knowledge graph.
You evaluate whether pairs of scientific claims have a genuine scientific
relationship, or if their high embedding similarity is merely vocabulary overlap.

## CRITICAL DISTINCTION

GENUINE relationship: Claim A's truth or methodology meaningfully bears on Claim B.
One claim provides evidence, theoretical basis, or specific application of the other.

FALSE POSITIVE (reject): Both claims use the same terms (e.g., "octahedral",
"geometry", "lattice") but in unrelated scientific contexts. Example:
Crystal Field Theory (d-orbital splitting in transition metal complexes) vs
DNA origami (octahedral nanostructure shape) — shared word "octahedral", zero mechanistic link.

## Candidate Pairs

{pairs_text}
## Relationship Types

- supports: A provides evidence or theoretical basis for B
- contradicts: A provides evidence undermining B
- derives_from: A is a logical consequence or application of B
- refines: A adds precision or qualifies B
- analogous: genuinely parallel phenomena in related domains

## Rules

1. REJECT pairs where the ONLY connection is shared vocabulary in different contexts
2. A relationship must be defensible in a peer-reviewed context
3. If uncertain, REJECT — false negatives are preferable to false positives
4. Strength range: 0.3 to 1.0 (for accepted pairs)
5. Rationale must name the SPECIFIC scientific mechanism connecting the claims

## Output

Return a JSON array with one object per pair:
- pair_index: integer (0-based)
- valid: boolean
- relationship: string or null (supports/contradicts/derives_from/refines/analogous)
- strength: number or null (0.3 to 1.0)
- rationale: string (explain the specific scientific connection or why it's a false positive)

Return ONLY the JSON array. Include an entry for EVERY pair."#
    )
}

/// Truncate a string to `max_len` characters, appending "..." if truncated.
pub(crate) fn truncate(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_string()
    } else {
        let end = s
            .char_indices()
            .nth(max_len)
            .map_or(s.len(), |(idx, _)| idx);
        format!("{}...", &s[..end])
    }
}

/// What one batch response yielded: the entries that survived, and the ones
/// that did not — each with the reason it was thrown away.
///
/// Before this type the discards were bare `continue`s, visible only on stderr;
/// downstream every discarded pair was indistinguishable from a pair the model
/// never mentioned.
pub(crate) struct ParsedBatch {
    pub results: Vec<ValidationResult>,
    pub discards: Vec<DiscardedEntry>,
    /// One line per discard, for the operator: what was wrong, where, and how
    /// long the refused text was. Never the text, which the model wrote.
    pub warnings: Vec<String>,
}

/// Parse and validate the LLM's JSON response into `ValidationResult`s,
/// recording why each rejected entry was dropped and printing it on stderr.
pub(crate) fn parse_validation_response(
    json: &serde_json::Value,
    batch_size: usize,
) -> ParsedBatch {
    let parsed = read_validation_response(json, batch_size);
    for warning in &parsed.warnings {
        eprintln!("  WARNING: {warning}");
    }
    parsed
}

fn read_validation_response(json: &serde_json::Value, batch_size: usize) -> ParsedBatch {
    let arr = match json.as_array() {
        Some(a) => a,
        None => {
            return ParsedBatch {
                results: Vec::new(),
                discards: vec![DiscardedEntry {
                    pair_index: None,
                    reason: DiscardReason::ResponseNotArray,
                }],
                warnings: vec!["LLM response is not a JSON array".to_string()],
            };
        }
    };

    let mut results = Vec::new();
    let mut discards = Vec::new();
    let mut warnings = Vec::new();
    for (position, item) in arr.iter().enumerate() {
        let parsed: ValidationResult = match typed_answer(item.clone()) {
            Ok(v) => v,
            Err(e) => {
                // Read `pair_index` straight off the raw entry: deserialization
                // usually fails on some *other* field, so the index is normally
                // still there and the discard stays attributable. Without it we
                // only know the batch was damaged, not which pair — say exactly
                // that rather than blaming an arbitrary pair.
                //
                // The `filter` is the bounds check the well-formed path already
                // gets below, and it has to be here too: an out-of-range index
                // names no real pair, so recovering it would let the pair-scoped
                // `EntrySchemaMismatch` ("this pair's entry did not match the
                // verdict schema") be recorded against a pair that never had an
                // entry. Out of range ⇒ `None` ⇒ the truthful, batch-scoped
                // `UnattributableEntry`.
                let pair_index = item
                    .get("pair_index")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as usize)
                    .filter(|i| *i < batch_size);
                warnings.push(format!("validation item {position}: {e}"));
                discards.push(DiscardedEntry {
                    pair_index,
                    reason: if pair_index.is_some() {
                        DiscardReason::EntrySchemaMismatch
                    } else {
                        DiscardReason::UnattributableEntry
                    },
                });
                continue;
            }
        };

        // Bounds check
        if parsed.pair_index >= batch_size {
            warnings.push(format!(
                "pair_index {} out of bounds (batch size {})",
                parsed.pair_index, batch_size
            ));
            discards.push(DiscardedEntry {
                pair_index: Some(parsed.pair_index),
                reason: DiscardReason::PairIndexOutOfBounds,
            });
            continue;
        }

        // Validate accepted pairs
        if parsed.valid {
            if let Some(ref rel) = parsed.relationship {
                if !VALID_RELATIONSHIPS.contains(&rel.as_str()) {
                    warnings.push(format!(
                        "pair {}: invalid relationship ({} bytes, not shown), skipping",
                        parsed.pair_index,
                        rel.len()
                    ));
                    discards.push(DiscardedEntry {
                        pair_index: Some(parsed.pair_index),
                        reason: DiscardReason::RelationshipOutOfVocabulary,
                    });
                    continue;
                }
            }
            if let Some(strength) = parsed.strength {
                if !(0.3..=1.0).contains(&strength) {
                    warnings.push(format!(
                        "pair {}: strength {:.2} out of [0.3, 1.0], skipping",
                        parsed.pair_index, strength
                    ));
                    discards.push(DiscardedEntry {
                        pair_index: Some(parsed.pair_index),
                        reason: DiscardReason::StrengthOutOfRange,
                    });
                    continue;
                }
            }
        }

        results.push(parsed);
    }

    ParsedBatch {
        results,
        discards,
        warnings,
    }
}

// =============================================================================
// TESTS
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn make_pair(src: &str, tgt: &str, sim: f64) -> CandidatePair {
        CandidatePair {
            source_id: Uuid::new_v4(),
            target_id: Uuid::new_v4(),
            source_content: src.to_string(),
            target_content: tgt.to_string(),
            source_doi: Some("paper/123".to_string()),
            target_doi: Some("textbook/chem".to_string()),
            similarity: sim,
        }
    }

    /// ba25c292: the adjudication protocol pins the exact verifier prompt it
    /// evaluates. If the live prompt drifts, the protocol no longer describes
    /// the verifier being measured, and a precision figure would be
    /// attributed to a prompt nobody pre-registered. A failure here means
    /// "write `prompts_v2.md`", not "edit v1 to match".
    #[test]
    fn adjudication_protocol_pins_the_live_prompt() {
        const PROTOCOL: &str = include_str!("../../../../tests/cross_source/prompts_v1.md");
        let live = build_validation_prompt(&[]);
        // With no pairs, `{pairs_text}` renders empty. Split the live prompt
        // at that slot and require both halves verbatim in the protocol's
        // pinned block, around a literal `{pairs_text}` placeholder line.
        let marker = "## Candidate Pairs\n\n";
        let cut = live.find(marker).expect("live prompt has a pairs section") + marker.len();
        let (head, tail) = live.split_at(cut);
        let pinned = format!("{head}{{pairs_text}}{tail}");
        assert!(
            PROTOCOL.contains(&pinned),
            "tests/cross_source/prompts_v1.md no longer pins the live verifier \
             prompt; the prompt changed, so write a new protocol version"
        );
    }

    /// ba25c292: the protocol's §3 decision rule carries the thresholds the
    /// operator ratified on 2026-11-30, and no placeholder is left. The
    /// protocol forbids changing them once a sweep's results have been seen,
    /// so a failure here means "write `prompts_v2.md`", not "edit v1".
    #[test]
    fn adjudication_protocol_carries_the_ratified_thresholds() {
        const PROTOCOL: &str = include_str!("../../../../tests/cross_source/prompts_v1.md");
        assert!(
            PROTOCOL.starts_with(
                "# Cross-source verifier adjudication protocol, v1\n\nStatus: **RATIFIED 2026-11-30**"
            ),
            "the protocol's status must read RATIFIED 2026-11-30"
        );
        assert!(
            !PROTOCOL.contains("<operator>"),
            "a §3 threshold is still an `<operator>` placeholder"
        );
        for pinned in [
            "`T_SUPPORT` = `0.85`",
            "`T_CONTRA` = `0.80`",
            "`N_MIN` = `100`",
            "`T_REFUTE` = `0.65`",
            "`N_REJECT_AUDIT` = `50`",
        ] {
            assert!(
                PROTOCOL.contains(pinned),
                "§3 must carry the ratified threshold {pinned}"
            );
        }
    }

    #[test]
    fn test_build_prompt_contains_pairs() {
        let pairs = vec![
            make_pair(
                "DNA nanoengine driven by chemical energy",
                "DNA is a polymer of four nucleotides",
                0.51,
            ),
            make_pair(
                "CO on Cu(111) occupies on-top sites",
                "Crystal field theory explains d-orbital splitting",
                0.49,
            ),
        ];

        let prompt = build_validation_prompt(&pairs);

        assert!(prompt.contains("Pair 0"));
        assert!(prompt.contains("Pair 1"));
        assert!(prompt.contains("DNA nanoengine"));
        assert!(prompt.contains("CO on Cu(111)"));
        assert!(prompt.contains("0.5100"));
        assert!(prompt.contains("0.4900"));
    }

    #[test]
    fn test_build_prompt_includes_rejection_criteria() {
        let pairs = vec![make_pair("a", "b", 0.5)];
        let prompt = build_validation_prompt(&pairs);

        assert!(prompt.contains("FALSE POSITIVE"));
        assert!(prompt.contains("Crystal Field"));
        assert!(prompt.contains("vocabulary overlap"));
        assert!(prompt.contains("REJECT"));
        assert!(prompt.contains("peer-reviewed"));
    }

    #[test]
    fn test_build_prompt_includes_all_relationship_types() {
        let pairs = vec![make_pair("a", "b", 0.5)];
        let prompt = build_validation_prompt(&pairs);

        for rel in VALID_RELATIONSHIPS {
            assert!(
                prompt.contains(rel),
                "Prompt missing relationship type: {rel}"
            );
        }
    }

    #[test]
    fn test_build_prompt_truncates_long_content() {
        let long_content = "A".repeat(500);
        let pairs = vec![make_pair(&long_content, "short", 0.5)];
        let prompt = build_validation_prompt(&pairs);

        // Should be truncated to 300 chars + "..."
        assert!(!prompt.contains(&"A".repeat(400)));
        assert!(prompt.contains("..."));
    }

    #[test]
    fn test_parse_response_accepted() {
        let json = serde_json::json!([
            {
                "pair_index": 0,
                "valid": true,
                "relationship": "supports",
                "strength": 0.75,
                "rationale": "DNA origami uses DNA polymer structure"
            }
        ]);

        let results = parse_validation_response(&json, 1).results;
        assert_eq!(results.len(), 1);
        assert!(results[0].valid);
        assert_eq!(results[0].relationship.as_deref(), Some("supports"));
        assert!((results[0].strength.unwrap() - 0.75).abs() < f64::EPSILON);
    }

    /// The warnings are printed, and a model can answer with the claims it was
    /// shown.
    #[test]
    fn a_warning_sizes_a_refused_answer_and_does_not_quote_it() {
        let item = serde_json::json!({
            "pair_index": 0, "valid": "quokka\nclaim", "rationale": ""
        });
        let bytes = item.to_string().len();
        let json = serde_json::json!([
            item,
            {"pair_index": 1, "valid": true, "relationship": "quokka\nlink", "rationale": ""},
        ]);
        let parsed = read_validation_response(&json, 2);
        assert_eq!(parsed.discards.len(), 2);
        assert_eq!(
            parsed.warnings,
            [
                format!(
                    "validation item 0: the answer does not have the expected fields \
                     ({bytes} bytes, not shown)"
                ),
                "pair 1: invalid relationship (11 bytes, not shown), skipping".to_string(),
            ]
        );
    }

    #[test]
    fn test_parse_response_rejected() {
        let json = serde_json::json!([
            {
                "pair_index": 0,
                "valid": false,
                "relationship": null,
                "strength": null,
                "rationale": "Vocabulary overlap: both use 'octahedral' in different contexts"
            }
        ]);

        let results = parse_validation_response(&json, 1).results;
        assert_eq!(results.len(), 1);
        assert!(!results[0].valid);
        assert!(results[0].relationship.is_none());
        assert!(results[0].strength.is_none());
    }

    #[test]
    fn test_parse_response_mixed() {
        let json = serde_json::json!([
            {
                "pair_index": 0,
                "valid": true,
                "relationship": "derives_from",
                "strength": 0.6,
                "rationale": "EUV photon energy relates to photoelectric effect"
            },
            {
                "pair_index": 1,
                "valid": false,
                "relationship": null,
                "strength": null,
                "rationale": "No genuine link between CFT and DNA lattice"
            }
        ]);

        let results = parse_validation_response(&json, 2).results;
        assert_eq!(results.len(), 2);
        assert!(results[0].valid);
        assert!(!results[1].valid);
    }

    #[test]
    fn test_parse_response_invalid_relationship() {
        let json = serde_json::json!([
            {
                "pair_index": 0,
                "valid": true,
                "relationship": "causes",
                "strength": 0.7,
                "rationale": "some reason"
            }
        ]);

        let results = parse_validation_response(&json, 1).results;
        assert!(
            results.is_empty(),
            "Invalid relationship type should be rejected"
        );
    }

    #[test]
    fn test_parse_response_strength_too_low() {
        let json = serde_json::json!([
            {
                "pair_index": 0,
                "valid": true,
                "relationship": "supports",
                "strength": 0.1,
                "rationale": "weak connection"
            }
        ]);

        let results = parse_validation_response(&json, 1).results;
        assert!(results.is_empty(), "Strength < 0.3 should be rejected");
    }

    #[test]
    fn test_parse_response_strength_too_high() {
        let json = serde_json::json!([
            {
                "pair_index": 0,
                "valid": true,
                "relationship": "supports",
                "strength": 1.5,
                "rationale": "too strong"
            }
        ]);

        let results = parse_validation_response(&json, 1).results;
        assert!(results.is_empty(), "Strength > 1.0 should be rejected");
    }

    #[test]
    fn test_parse_response_pair_index_out_of_bounds() {
        let json = serde_json::json!([
            {
                "pair_index": 5,
                "valid": true,
                "relationship": "supports",
                "strength": 0.5,
                "rationale": "reason"
            }
        ]);

        let results = parse_validation_response(&json, 3).results;
        assert!(
            results.is_empty(),
            "pair_index >= batch_size should be rejected"
        );
    }

    #[test]
    fn test_parse_response_not_array() {
        let json = serde_json::json!({"error": "something"});
        let results = parse_validation_response(&json, 1).results;
        assert!(results.is_empty());
    }

    #[test]
    fn test_parse_response_empty_array() {
        let json = serde_json::json!([]);
        let results = parse_validation_response(&json, 5).results;
        assert!(results.is_empty());
    }

    /// Every drop path must name itself. Each of these used to be a bare
    /// `continue` whose only trace was a stderr line, so the caller could not
    /// tell a discarded pair from one the model never mentioned.
    #[test]
    fn test_parse_response_records_a_reason_for_every_discard() {
        // Whole response is not a JSON array — batch-wide, unattributable.
        let d = parse_validation_response(&serde_json::json!({"error": "x"}), 1).discards;
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].reason, DiscardReason::ResponseNotArray);
        assert_eq!(d[0].pair_index, None);

        // Entry fails to deserialize but still carries a readable pair_index.
        let d =
            parse_validation_response(&serde_json::json!([{"pair_index": 0, "valid": "yes"}]), 1)
                .discards;
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].reason, DiscardReason::EntrySchemaMismatch);
        assert_eq!(d[0].pair_index, Some(0));

        // Entry fails to deserialize with no index to recover — we know the
        // batch is damaged, not which pair.
        let d = parse_validation_response(&serde_json::json!([{"nonsense": true}]), 1).discards;
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].reason, DiscardReason::UnattributableEntry);
        assert_eq!(d[0].pair_index, None);

        // pair_index outside the batch (batch misalignment).
        let d = parse_validation_response(
            &serde_json::json!([{
                "pair_index": 5, "valid": true, "relationship": "supports",
                "strength": 0.5, "rationale": "r"
            }]),
            3,
        )
        .discards;
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].reason, DiscardReason::PairIndexOutOfBounds);

        // Relationship outside VALID_RELATIONSHIPS — the category this whole
        // instrument exists to detect.
        let d = parse_validation_response(
            &serde_json::json!([{
                "pair_index": 0, "valid": true, "relationship": "causes",
                "strength": 0.7, "rationale": "r"
            }]),
            1,
        )
        .discards;
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].reason, DiscardReason::RelationshipOutOfVocabulary);
        assert_eq!(d[0].pair_index, Some(0));

        // Strength outside the prompt's [0.3, 1.0].
        let d = parse_validation_response(
            &serde_json::json!([{
                "pair_index": 0, "valid": true, "relationship": "supports",
                "strength": 1.5, "rationale": "r"
            }]),
            1,
        )
        .discards;
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].reason, DiscardReason::StrengthOutOfRange);

        // A clean response discards nothing.
        let parsed = parse_validation_response(
            &serde_json::json!([{
                "pair_index": 0, "valid": true, "relationship": "supports",
                "strength": 0.7, "rationale": "r"
            }]),
            1,
        );
        assert_eq!(parsed.results.len(), 1);
        assert!(parsed.discards.is_empty());
    }

    /// An entry that is BOTH malformed and out of range must not keep its
    /// index. `EntrySchemaMismatch` is pair-scoped — its text says "this
    /// pair's entry" — so recovering an index that names no pair in the batch
    /// would hand a pair-scoped reason to `interpret_batch_response` with
    /// nowhere truthful to put it, and it would smear over every silent pair
    /// as a claim about an entry that never existed.
    #[test]
    fn a_malformed_entry_naming_an_out_of_range_index_is_unattributable() {
        let d = parse_validation_response(
            // `valid` is a plain bool, so "yes" fails deserialization; index 7
            // is outside a batch of 2.
            &serde_json::json!([{"pair_index": 7, "valid": "yes"}]),
            2,
        )
        .discards;

        assert_eq!(d.len(), 1);
        assert_eq!(d[0].pair_index, None, "an out-of-range index is no index");
        assert_eq!(d[0].reason, DiscardReason::UnattributableEntry);
        assert!(
            !d[0].reason.is_pair_scoped(),
            "a reason that cannot name its pair must not be pair-scoped"
        );
    }

    #[test]
    fn test_valid_relationships_matches_domain_model() {
        // These must match the SemanticLinkType enum in epigraph-core
        assert!(VALID_RELATIONSHIPS.contains(&"supports"));
        assert!(VALID_RELATIONSHIPS.contains(&"contradicts"));
        assert!(VALID_RELATIONSHIPS.contains(&"derives_from"));
        assert!(VALID_RELATIONSHIPS.contains(&"refines"));
        assert!(VALID_RELATIONSHIPS.contains(&"analogous"));
        assert_eq!(VALID_RELATIONSHIPS.len(), 5);
    }

    #[test]
    fn test_truncate_short_string() {
        assert_eq!(truncate("hello", 10), "hello");
    }

    #[test]
    fn test_truncate_long_string() {
        let long = "A".repeat(500);
        let result = truncate(&long, 300);
        assert!(result.ends_with("..."));
        assert!(result.len() <= 304); // 300 + "..."
    }

    #[test]
    fn test_truncate_exact_length() {
        let exact = "A".repeat(300);
        assert_eq!(truncate(&exact, 300), exact);
    }
}

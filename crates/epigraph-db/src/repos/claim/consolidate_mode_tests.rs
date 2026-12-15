use super::ConsolidateMode;

#[test]
fn the_three_modes_parse_and_rewrite_is_a_merge() {
    assert_eq!(
        ConsolidateMode::parse("identity"),
        Ok(ConsolidateMode::Identity)
    );
    assert_eq!(
        ConsolidateMode::parse(" Merge "),
        Ok(ConsolidateMode::Merge)
    );
    assert_eq!(
        ConsolidateMode::parse("rewrite"),
        Ok(ConsolidateMode::Merge)
    );
    assert_eq!(
        ConsolidateMode::parse("abstract"),
        Ok(ConsolidateMode::Abstract)
    );
    assert_eq!(
        ConsolidateMode::parse("obliterate"),
        Err("obliterate".to_string())
    );
    // `rewrite` is an alias, not a fourth recorded mode.
    assert_eq!(
        ConsolidateMode::parse("rewrite").map(ConsolidateMode::as_str),
        Ok("merge")
    );
}

#[test]
fn only_merge_retires_its_sources() {
    assert!(ConsolidateMode::Merge.retires_sources());
    assert!(!ConsolidateMode::Abstract.retires_sources());
    assert!(!ConsolidateMode::Identity.retires_sources());
}

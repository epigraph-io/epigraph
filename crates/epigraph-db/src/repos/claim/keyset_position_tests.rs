use super::{KeysetPosition, LabelCursor};
use uuid::Uuid;

const ID: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";

/// Postgres `timestamptz`'s earliest value, written out rather than
/// imported so the test pins the decoder's bound, not the constant.
const PG_MIN_MICROS: i64 = -210_866_803_200_000_000;

fn at(micros: i64) -> KeysetPosition {
    KeysetPosition {
        created_at: chrono::DateTime::from_timestamp_micros(micros).unwrap(),
        id: Uuid::parse_str(ID).unwrap(),
    }
}

#[test]
fn the_token_is_k1_micros_id_and_round_trips() {
    let p = at(1_790_000_000_123_456);
    assert_eq!(p.encode(), format!("k1.1790000000123456.{ID}"));
    assert_eq!(KeysetPosition::decode(&p.encode()), Some(p));
    // A pre-epoch position and Postgres's earliest one round-trip too.
    for micros in [-1, PG_MIN_MICROS] {
        let p = at(micros);
        assert_eq!(KeysetPosition::decode(&p.encode()), Some(p), "{micros}");
    }
}

#[test]
fn a_foreign_prefix_is_refused() {
    for bad in [
        format!("k2.1790000000123456.{ID}"),
        format!("K1.1790000000123456.{ID}"),
        format!("1790000000123456.{ID}"),
        format!(".1790000000123456.{ID}"),
        format!("x.k1.1790000000123456.{ID}"),
    ] {
        assert_eq!(KeysetPosition::decode(&bad), None, "must refuse {bad:?}");
    }
}

#[test]
fn non_numeric_micros_are_refused() {
    // Each token carries a well-formed id, so only the micros parse
    // refuses it.
    for bad in [
        format!("k1.notanumber.{ID}"),
        format!("k1..{ID}"),
        format!("k1.0x10.{ID}"),
        format!("k1.1e6.{ID}"),
        format!("k1.99999999999999999999.{ID}"),
    ] {
        assert_eq!(KeysetPosition::decode(&bad), None, "must refuse {bad:?}");
    }
}

#[test]
fn a_missing_or_malformed_id_is_refused() {
    // Each token carries valid micros, so the id parse or the missing
    // separator refuses it.
    for bad in [
        "k1.1790000000123456".to_string(),
        "k1.1790000000123456.".to_string(),
        "k1.1790000000123456.not-a-uuid".to_string(),
        // Splits at the first dot: micros `1`, id `5.<id>`.
        format!("k1.1.5.{ID}"),
    ] {
        assert_eq!(KeysetPosition::decode(&bad), None, "must refuse {bad:?}");
    }
}

#[test]
fn micros_below_the_postgres_minimum_are_refused() {
    // Inside chrono's range, so only the explicit bound refuses them.
    assert!(chrono::DateTime::from_timestamp_micros(PG_MIN_MICROS - 1).is_some());
    for micros in [PG_MIN_MICROS - 1, -230_000_000_000_000_000] {
        let bad = format!("k1.{micros}.{ID}");
        assert_eq!(KeysetPosition::decode(&bad), None, "must refuse {bad:?}");
    }
    assert!(KeysetPosition::decode(&format!("k1.{PG_MIN_MICROS}.{ID}")).is_some());
}

#[test]
fn label_cursor_is_the_same_type() {
    fn takes(p: KeysetPosition) -> KeysetPosition {
        p
    }
    let old = LabelCursor {
        created_at: at(7).created_at,
        id: at(7).id,
    };
    assert_eq!(takes(old), at(7));
    assert_eq!(LabelCursor::decode(&at(7).encode()), Some(at(7)));
}

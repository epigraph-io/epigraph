//! The one range check for a caller-supplied number in `[0.0, 1.0]`.
//!
//! A confidence, strength, reliability, truth value or `min_truth` filter a
//! caller sends is refused when it is out of range, not clamped. A clamp
//! answered a caller who sent `1.5` as if it had sent `1.0`, a `NaN` as some
//! default, and the caller never learned its number was wrong. The MCP tools
//! map the error to `INVALID_PARAMS`, the REST routes to a 400.
//!
//! A value the server COMPUTES (a product of weights, a decayed belief) may
//! still be clamped where it is computed: that is rounding, not a caller's
//! input.

use std::fmt;

/// A caller's number that is not in `[0.0, 1.0]`: below 0, above 1, `NaN`, or
/// an infinity. Names the field and the value it was sent.
#[derive(Debug, Clone, PartialEq)]
pub struct UnitIntervalError {
    /// The parameter name, as the caller spells it (e.g. `confidence`, or a
    /// path such as `phases[0].steps[1].confidence`).
    pub field: String,
    /// The value the caller sent.
    pub value: f64,
}

impl fmt::Display for UnitIntervalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} must be a number from 0.0 to 1.0, got {}",
            self.field, self.value
        )
    }
}

impl std::error::Error for UnitIntervalError {}

/// `v` when it is in `[0.0, 1.0]` (both ends included), else the error naming
/// `name` and `v`. `NaN` and both infinities are refused.
///
/// # Errors
/// [`UnitIntervalError`] for any value outside `[0.0, 1.0]`, `NaN` included.
pub fn validate_unit_interval(name: &str, v: f64) -> Result<f64, UnitIntervalError> {
    // `contains` is false for NaN (every comparison with NaN is false) and for
    // both infinities, so this one test covers all of them.
    if (0.0..=1.0).contains(&v) {
        Ok(v)
    } else {
        Err(UnitIntervalError {
            field: name.to_string(),
            value: v,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_closed_interval_is_accepted_ends_included() {
        for v in [0.0, -0.0, 0.5, 1.0, f64::MIN_POSITIVE] {
            assert_eq!(validate_unit_interval("confidence", v), Ok(v), "{v}");
        }
    }

    #[test]
    fn out_of_range_nan_and_infinities_are_refused() {
        for v in [
            1.5,
            -0.1,
            1.0 + f64::EPSILON,
            -f64::MIN_POSITIVE,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            let err = validate_unit_interval("strength", v).expect_err("out of range");
            assert_eq!(err.field, "strength");
            assert_eq!(err.value.to_bits(), v.to_bits(), "{v}");
        }
        let err = validate_unit_interval("strength", f64::NAN).expect_err("NaN");
        assert!(err.value.is_nan());
    }

    #[test]
    fn the_message_names_the_field_and_the_value() {
        let msg = validate_unit_interval("min_truth", 1.5)
            .expect_err("1.5")
            .to_string();
        assert_eq!(msg, "min_truth must be a number from 0.0 to 1.0, got 1.5");
        let msg = validate_unit_interval("reliability", f64::NAN)
            .expect_err("NaN")
            .to_string();
        assert_eq!(msg, "reliability must be a number from 0.0 to 1.0, got NaN");
    }
}

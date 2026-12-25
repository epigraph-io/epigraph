//! Value parsers for the operator commands' number flags.
//!
//! `str::parse::<f64>` accepts "nan" and "inf". Every comparison with a NaN is
//! false, so a NaN threshold or floor turns off the check it was given for; these
//! refuse one before a run starts. Each works as a clap `value_parser` and on a
//! hand-read argument.

/// A finite number.
///
/// # Errors
/// The refusal's text, for anything else.
pub fn finite(raw: &str) -> Result<f64, String> {
    let value: f64 = raw.parse().map_err(|e| format!("{e}"))?;
    if value.is_finite() {
        Ok(value)
    } else {
        Err("must be a finite number".to_string())
    }
}

/// A finite number, 0 or more.
///
/// # Errors
/// The refusal's text, for anything else.
pub fn non_negative(raw: &str) -> Result<f64, String> {
    finite(raw)
        .ok()
        .filter(|v| *v >= 0.0)
        .ok_or_else(|| "must be a finite number, 0 or more".to_string())
}

/// A free-space floor in GB. 0 says "no floor" explicitly.
///
/// # Errors
/// The refusal's text, for anything but a finite number, 0 or more.
pub fn free_space_gb(raw: &str) -> Result<f64, String> {
    non_negative(raw)
        .map_err(|_| "the free-space floor must be a finite number of GB, 0 or more".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_numbers_in_range_parse() {
        for raw in ["nan", "NaN", "-nan", "inf", "-inf", "1e999", "", "x"] {
            assert!(finite(raw).is_err(), "{raw}");
            assert!(non_negative(raw).is_err(), "{raw}");
            assert!(free_space_gb(raw).is_err(), "{raw}");
        }
        assert_eq!(finite("-0.5"), Ok(-0.5));
        assert!(non_negative("-0.5").is_err());
        assert!(free_space_gb("-20").is_err());
        assert_eq!(non_negative("0"), Ok(0.0));
        assert_eq!(free_space_gb("12.5"), Ok(12.5));
    }
}

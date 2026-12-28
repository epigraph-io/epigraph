//! A set environment variable that cannot be read.

/// Refuse `var` when it is set to something that is not valid Unicode.
/// `std::env::var(..).ok()` reads that as unset, so the default would silently
/// stand in for what the operator set.
///
/// # Errors
/// The refusal, which names the variable and never shows the value.
pub fn check(var: &str) -> Result<(), String> {
    match std::env::var(var) {
        Err(std::env::VarError::NotUnicode(_)) => Err(format!(
            "{var} is set, but its value is not valid Unicode; refusing to read it as unset"
        )),
        _ => Ok(()),
    }
}

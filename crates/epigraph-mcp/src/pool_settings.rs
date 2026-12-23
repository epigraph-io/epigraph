//! The options of the MCP server's one database pool (backlog 8ec97b71).

use std::time::Duration;

use epigraph_db::ScopedPoolOptions;

/// Each pooled connection's `statement_timeout`, in milliseconds. Unset or
/// blank is [`DEFAULT_DB_STATEMENT_TIMEOUT`]; `0` leaves the database's own
/// setting in place.
pub const DB_STATEMENT_TIMEOUT_ENV: &str = "EPIGRAPH_MCP_DB_STATEMENT_TIMEOUT_MS";

/// Five minutes, the request pool default of the API
/// (`epigraph_api::serving::DEFAULT_DB_STATEMENT_TIMEOUT`): far above any
/// statement a tool call should issue, so it only ends a runaway one.
pub const DEFAULT_DB_STATEMENT_TIMEOUT: Duration = Duration::from_secs(300);

/// The pool options of the server, from [`DB_STATEMENT_TIMEOUT_ENV`]'s raw
/// value (`None` = unset).
///
/// This is the process's only pool, so the timeout bounds every statement on
/// it: tool calls, the work they detach (queued ingests, embedding, audit
/// rows), the boot checks and the periodic re-checks. Time a statement waits
/// on a lock counts. Ten connections and a 5 s acquire timeout, so a saturated
/// server fails fast instead of queueing.
///
/// # Errors
/// A value that is not a whole number PostgreSQL can hold is an error naming
/// the variable, not a default.
pub fn pool_options(statement_timeout_ms: Option<&str>) -> Result<ScopedPoolOptions, String> {
    let statement_timeout = match statement_timeout_ms
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        None => Some(DEFAULT_DB_STATEMENT_TIMEOUT),
        Some(raw) => match raw.parse::<u64>() {
            Ok(0) => None,
            Ok(ms) if i32::try_from(ms).is_ok() => Some(Duration::from_millis(ms)),
            _ => {
                return Err(format!(
                    "{DB_STATEMENT_TIMEOUT_ENV}={raw:?} is not a whole number of milliseconds \
                     (0 to {})",
                    i32::MAX
                ))
            }
        },
    };
    Ok(ScopedPoolOptions {
        max_connections: 10,
        acquire_timeout: Duration::from_secs(5),
        statement_timeout,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_is_five_minutes_and_zero_turns_it_off() {
        for unset in [None, Some(""), Some("  ")] {
            let o = pool_options(unset).expect("default");
            assert_eq!(o.statement_timeout, Some(Duration::from_secs(300)));
            assert_eq!(o.max_connections, 10);
            assert_eq!(o.acquire_timeout, Duration::from_secs(5));
        }
        let set = pool_options(Some(" 1500 ")).expect("valid");
        assert_eq!(set.statement_timeout, Some(Duration::from_millis(1500)));
        assert_eq!(
            pool_options(Some("0")).expect("zero").statement_timeout,
            None
        );
    }

    #[test]
    fn a_malformed_timeout_is_refused_by_name() {
        for bad in ["30s", "-5", "1.5", "2147483648"] {
            let err = pool_options(Some(bad)).expect_err(bad);
            assert!(err.contains(DB_STATEMENT_TIMEOUT_ENV), "{err}");
            assert!(err.contains(bad), "{err}");
        }
    }
}

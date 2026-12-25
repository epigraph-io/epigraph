//! A request body or query string carrying a NUL character answers `400`.
//!
//! PostgreSQL stores U+0000 in neither `text` nor `jsonb`, while JSON
//! (`"\u0000"`) and form encoding (`%00`) can both spell it, so without this
//! the database is what refuses it and the caller reads a server fault.
//!
//! The body is scanned as the handler reads it, not buffered here: the scope
//! checks that run before a body is parsed still answer first, and each route
//! keeps its own body limit. At the first NUL the body ends in an error, so no
//! extractor yields the value. A handler that takes an optional body and
//! succeeds without it keeps its answer, as it does for any malformed body.
//!
//! Each router installs the layer inside the ones that set its response
//! headers, and outside any other reader of the body. The OAuth router uses
//! [`refuse_nul_oauth_body`]: its error has RFC 6749's shape, and a body that is
//! not JSON is scanned as a form whatever its type, because `/oauth/token` and
//! `/oauth/revoke` parse it so.
//!
//! A raw `0x00` byte is looked for in a form only: JSON does not allow one, and
//! the parser already answers it `400`.
//!
//! The refusal of a body keeps the headers the route put on the answer it
//! replaces. A query string is refused before the handler runs, so there are
//! none to keep: that answer carries `Cache-Control: private, no-store` and
//! `Vary: Authorization` on every route.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use axum::{
    body::{Body, Bytes},
    extract::Request,
    http::{
        header::{
            CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, TRANSFER_ENCODING, VARY,
        },
        HeaderMap, HeaderValue,
    },
    middleware::Next,
    response::{IntoResponse, Response},
};
use futures::StreamExt;

use crate::errors::ApiError;

/// How a media type spells U+0000.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Encoding {
    /// `\u0000`, where the backslash is not itself escaped.
    Json,
    /// `%00`, or the byte itself.
    Form,
}

impl Encoding {
    /// The encoding of a request's body, `None` for one that is not scanned.
    fn of(headers: &HeaderMap) -> Option<Self> {
        let value = headers.get(CONTENT_TYPE)?.to_str().ok()?;
        let essence = value.split(';').next()?.trim().to_ascii_lowercase();
        if essence == "application/x-www-form-urlencoded" {
            return Some(Self::Form);
        }
        let subtype = essence.strip_prefix("application/")?;
        (subtype == "json" || subtype.ends_with("+json")).then_some(Self::Json)
    }
}

/// Whether the body is JSON by its media type (`application/json` or
/// `application/*+json`, in any case). `/oauth/token` and `/oauth/revoke` parse
/// by this too, so a body is scanned as what it is parsed as.
pub(crate) fn is_json(headers: &HeaderMap) -> bool {
    Encoding::of(headers) == Some(Encoding::Json)
}

/// Finds the spelling across chunk boundaries.
struct Scanner {
    encoding: Encoding,
    /// How many bytes of the spelling the input currently ends with.
    matched: usize,
}

impl Scanner {
    /// Whether the spelling is complete within `chunk`.
    fn finds_nul(&mut self, chunk: &[u8]) -> bool {
        let spelling: &[u8] = match self.encoding {
            Encoding::Json => br"\u0000",
            Encoding::Form => b"%00",
        };
        for &byte in chunk {
            if byte == 0 && self.encoding == Encoding::Form {
                return true;
            }
            // In JSON the byte after a backslash belongs to its escape, so the
            // second backslash of `\\` starts nothing.
            let escaped = self.encoding == Encoding::Json && self.matched == 1;
            self.matched = if byte == spelling[self.matched] {
                self.matched + 1
            } else {
                usize::from(byte == spelling[0] && !escaped)
            };
            if self.matched == spelling.len() {
                return true;
            }
        }
        false
    }
}

/// The refusal's text for the part of the request the NUL is in.
fn refusal_text(part: &str) -> String {
    format!("the {part} contains a NUL character (U+0000), which cannot be stored")
}

fn bad_request(part: &str) -> ApiError {
    ApiError::BadRequest {
        message: refusal_text(part),
    }
}

fn oauth_invalid_request(part: &str) -> ApiError {
    ApiError::OAuthGrantError {
        error: "invalid_request",
        description: refusal_text(part),
    }
}

/// See the module text.
pub async fn refuse_nul_body(request: Request, next: Next) -> Response {
    let encoding = Encoding::of(request.headers());
    scan(encoding, request, next, bad_request).await
}

/// [`refuse_nul_body`] for the OAuth router; see the module text.
pub async fn refuse_nul_oauth_body(request: Request, next: Next) -> Response {
    let encoding = Encoding::of(request.headers()).unwrap_or(Encoding::Form);
    scan(Some(encoding), request, next, oauth_invalid_request).await
}

async fn scan(
    encoding: Option<Encoding>,
    request: Request,
    next: Next,
    refusal: fn(&str) -> ApiError,
) -> Response {
    let mut query = Scanner {
        encoding: Encoding::Form,
        matched: 0,
    };
    if query.finds_nul(request.uri().query().unwrap_or_default().as_bytes()) {
        let mut response = refusal("query string").into_response();
        let headers = response.headers_mut();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
        headers.insert(VARY, HeaderValue::from_static("Authorization"));
        return response;
    }
    let Some(encoding) = encoding else {
        return next.run(request).await;
    };
    let found = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&found);
    let mut scanner = Scanner {
        encoding,
        matched: 0,
    };
    let request = request.map(|body| {
        Body::from_stream(body.into_data_stream().map(move |chunk| {
            let chunk: Bytes = chunk?;
            if scanner.finds_nul(&chunk) {
                seen.store(true, Ordering::Relaxed);
                return Err(axum::Error::new(
                    "the request body contains a NUL character",
                ));
            }
            Ok(chunk)
        }))
    });
    let response = next.run(request).await;
    if found.load(Ordering::Relaxed) && !response.status().is_success() {
        return replace(response, refusal("request body").into_response());
    }
    response
}

/// `refusal` with the headers of the answer it replaces, except those that
/// describe that answer's body and those the refusal sets itself.
fn replace(replaced: Response, mut refusal: Response) -> Response {
    let mut kept = replaced.headers().clone();
    for name in [
        CONTENT_TYPE,
        CONTENT_LENGTH,
        CONTENT_ENCODING,
        TRANSFER_ENCODING,
    ] {
        kept.remove(name);
    }
    for name in refusal.headers().keys() {
        kept.remove(name);
    }
    refusal.headers_mut().extend(kept);
    refusal
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finds(encoding: Encoding, chunks: &[&str]) -> bool {
        let mut scanner = Scanner {
            encoding,
            matched: 0,
        };
        chunks.iter().any(|c| scanner.finds_nul(c.as_bytes()))
    }

    #[test]
    fn a_json_nul_is_found_wherever_the_chunks_split() {
        let body = r#"{"a":"x\\\u0000y"}"#;
        assert!(finds(Encoding::Json, &[body]));
        for at in 0..=body.len() {
            let (a, b) = body.split_at(at);
            assert!(finds(Encoding::Json, &[a, b]), "split at {at}");
        }
        assert!(finds(Encoding::Json, &[r#""\n\u0000""#]));
        assert!(finds(Encoding::Json, &[r#""\u000\u0000""#]));
    }

    #[test]
    fn json_that_only_resembles_a_nul_is_not_one() {
        for body in [r#""\\u0000""#, r#""\\\\u0000""#, r#""u0000 %00 \u000A""#] {
            assert!(!finds(Encoding::Json, &[body]), "{body}");
        }
        // Not JSON at all: left to the parser.
        assert!(!finds(Encoding::Json, &["\"a\0b\""]));
    }

    #[test]
    fn a_form_nul_is_found_and_its_neighbours_are_not() {
        for body in ["a=%00", "a=%%00", "a=%0%00", "a=x\0y", "a=%0\0"] {
            assert!(finds(Encoding::Form, &[body]), "{body}");
        }
        assert!(finds(Encoding::Form, &["a=%", "0", "0"]));
        for body in ["a=%2500", "a=%01", "a=00", r"a=\u0000"] {
            assert!(!finds(Encoding::Form, &[body]), "{body}");
        }
    }

    #[test]
    fn the_media_type_picks_the_spelling() {
        let of = |v: &'static str| {
            let mut h = HeaderMap::new();
            h.insert(CONTENT_TYPE, v.parse().unwrap());
            Encoding::of(&h)
        };
        assert_eq!(of("application/json"), Some(Encoding::Json));
        assert_eq!(of("Application/JSON; charset=utf-8"), Some(Encoding::Json));
        assert_eq!(of("application/problem+json"), Some(Encoding::Json));
        assert_eq!(
            of("application/x-www-form-urlencoded"),
            Some(Encoding::Form)
        );
        assert_eq!(of("application/octet-stream"), None);
        assert_eq!(of("application/jsonlines"), None);
        assert_eq!(Encoding::of(&HeaderMap::new()), None);
    }
}

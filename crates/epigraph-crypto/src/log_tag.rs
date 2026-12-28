//! A short tag for an id that a log line must not show.

use sha2::{Digest, Sha256};
use uuid::Uuid;

/// How many hex digits of the digest a tag keeps.
const TAG_LEN: usize = 12;

/// The tag a log line carries for `id`: the first 12 hex digits of the
/// SHA-256 of its text form (lowercase, hyphenated).
///
/// An elevation ticket, session, admin act or enrollment is acted on by its
/// id, so a log line names it by this tag. Lines of one ceremony carry the
/// same tag, and an id at hand gives its tag in SQL as well:
/// `left(encode(sha256(convert_to(id::text, 'UTF8')), 'hex'), 12)`.
#[must_use]
pub fn log_tag(id: Uuid) -> String {
    let digest = Sha256::digest(id.hyphenated().to_string());
    let mut tag: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    tag.truncate(TAG_LEN);
    tag
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tag_is_the_start_of_the_sha256_of_the_ids_text() {
        // printf '%s' 01234567-89ab-cdef-0123-456789abcdef | sha256sum
        let id = Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
        assert_eq!(log_tag(id), "a23d006bb020");
        assert_ne!(log_tag(id), log_tag(Uuid::nil()));
    }
}

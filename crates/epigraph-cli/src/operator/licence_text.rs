//! What a recorded licence TEXT says about keeping a source's passage, read
//! for an act nobody can undo (`strip-evidence-passages`).
//!
//! `papers.licence` is free text. The ingest gate
//! ([`passage_retention_permitted`]) needs one bit, and reads every spelling
//! it does not know as "not permitted": right for a write that can be made
//! again, wrong for a deletion. `CC BY 4.0 International` is not permitted
//! there and is an open licence all the same. So a text permits, or is one
//! known to refuse, or says nothing was recorded, or is
//! [`Reading::Unrecognised`], which a deletion must not rest on.

use epigraph_core::domain::evidence::is_placeholder_id;
use epigraph_ingest::common::licence::passage_retention_permitted;

/// What a licence text says about keeping a passage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reading {
    /// The ingest gate's allowlist has it.
    Permits,
    /// A text known to refuse: see [`refuses`].
    Refuses,
    /// Neither. An open licence in another spelling reads like this, and so
    /// does free text: somebody has to normalise it.
    Unrecognised,
    /// Blank, or a word for "nobody recorded one".
    Unrecorded,
}

impl Reading {
    /// Whether the text may stand for a licence that permits.
    #[must_use]
    pub const fn may_permit(self) -> bool {
        matches!(self, Self::Permits | Self::Unrecognised)
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Permits => "permits retention",
            Self::Refuses => "does not permit retention",
            Self::Unrecognised => "NOT RECOGNISED, holds its rows until normalised",
            Self::Unrecorded => "read as no licence recorded",
        }
    }
}

/// Words for "no licence is recorded", beside the document-key placeholders.
const UNRECORDED: [&str; 14] = [
    "N A",
    "NO LICENCE",
    "NO LICENSE",
    "LICENCE UNKNOWN",
    "LICENSE UNKNOWN",
    "UNKNOWN LICENCE",
    "UNKNOWN LICENSE",
    "NOT AVAILABLE",
    "NOT KNOWN",
    "NOT RECORDED",
    "NOT SPECIFIED",
    "UNRECORDED",
    "UNSPECIFIED",
    "TODO",
];

/// Whole texts that refuse.
const REFUSED: [&str; 4] = [
    "ALL RIGHTS RESERVED",
    "CLOSED",
    "CLOSED ACCESS",
    "PROPRIETARY",
];

/// What may stand in a Creative Commons licence's name or URL beside its
/// elements. `OR`, `EXCEPT` and the like are not here, so a text that names
/// a licence and qualifies it is not recognised.
const CC_WORDS: [&str; 35] = [
    "CC",
    "CREATIVE",
    "COMMONS",
    "CREATIVECOMMONS",
    "HTTP",
    "HTTPS",
    "WWW",
    "ORG",
    "LICENSE",
    "LICENSES",
    "LICENCE",
    "DEED",
    "EN",
    "LEGALCODE",
    "BY",
    "ATTRIBUTION",
    "SA",
    "SHARE",
    "ALIKE",
    "SHAREALIKE",
    "INTERNATIONAL",
    "UNPORTED",
    "GENERIC",
    "IGO",
    "US",
    "UK",
    "AU",
    "NZ",
    "DE",
    "FR",
    "NL",
    "ES",
    "IT",
    "JP",
    "AT",
];

/// The elements that make a Creative Commons licence refuse.
const CC_RESTRICTIONS: [&str; 5] = ["NC", "ND", "NONCOMMERCIAL", "NODERIVATIVES", "NODERIVS"];

const ARXIV_WORDS: [&str; 7] = [
    "ARXIV",
    "NONEXCLUSIVE",
    "DISTRIB",
    "HTTP",
    "HTTPS",
    "ORG",
    "LICENSES",
];

fn is_number(word: &str) -> bool {
    word.bytes().all(|b| b.is_ascii_digit())
}

/// Whether `words` are nothing but one Creative Commons licence with a
/// non-commercial or no-derivatives element. The licence may be named twice
/// (`Creative Commons Attribution-NonCommercial 4.0 (CC BY-NC 4.0)`): each
/// naming must carry its restriction, so `CC BY 4.0 / CC BY-NC 4.0` does not
/// count. Nor does a text with a number straight after `CC` or `Commons`:
/// `CC 0` is a dedication, and it has no `BY` to be told apart by.
fn is_restricted_cc(words: &[&str]) -> bool {
    let restricts = |w: &&str| CC_RESTRICTIONS.contains(w);
    let mut namings = words
        .split(|w| matches!(*w, "BY" | "ATTRIBUTION"))
        .skip(1)
        .peekable();
    matches!(
        words.first(),
        Some(&("CC" | "CREATIVE" | "HTTP" | "HTTPS" | "CREATIVECOMMONS"))
    ) && words
        .iter()
        .any(|w| matches!(*w, "CC" | "COMMONS" | "CREATIVECOMMONS"))
        && words
            .iter()
            .all(|w| CC_WORDS.contains(w) || restricts(w) || is_number(w))
        && !words
            .windows(2)
            .any(|w| matches!(w[0], "CC" | "COMMONS" | "CREATIVECOMMONS") && is_number(w[1]))
        && namings.peek().is_some()
        && namings.all(|naming| naming.iter().any(restricts))
}

/// Whether `words` are nothing but arXiv's non-exclusive distribution licence.
fn is_arxiv_nonexclusive(words: &[&str]) -> bool {
    ARXIV_WORDS[..3].iter().all(|w| words.contains(w))
        && words
            .iter()
            .all(|w| ARXIV_WORDS.contains(w) || is_number(w))
}

fn refuses(words: &[&str]) -> bool {
    REFUSED.contains(&words.join(" ").as_str())
        || is_restricted_cc(words)
        || is_arxiv_nonexclusive(words)
}

/// Read a `papers.licence` value.
#[must_use]
pub fn read(licence: Option<&str>) -> Reading {
    let text = licence.unwrap_or("");
    if passage_retention_permitted(Some(text)) {
        return Reading::Permits;
    }
    let upper = text.to_ascii_uppercase();
    let words: Vec<&str> = upper
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    let joined = words
        .join(" ")
        .replace("NON COMMERCIAL", "NONCOMMERCIAL")
        .replace("NO DERIV", "NODERIV");
    let words: Vec<&str> = joined.split_whitespace().collect();
    if is_placeholder_id(text) || words.is_empty() || UNRECORDED.contains(&joined.as_str()) {
        Reading::Unrecorded
    } else if refuses(&words) {
        Reading::Refuses
    } else {
        Reading::Unrecognised
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_refuses_only_when_it_is_known_to() {
        for (reading, texts) in [
            (
                Reading::Permits,
                &["CC-BY-4.0", "cc by 4.0", "CC0", "Public Domain"][..],
            ),
            (
                Reading::Refuses,
                &[
                    "CC-BY-NC-4.0",
                    "CC BY-NC-ND 4.0",
                    "cc-by-nd-3.0-IGO",
                    "https://creativecommons.org/licenses/by-nc-sa/4.0/",
                    "Creative Commons Attribution-NonCommercial 4.0 International",
                    "Creative Commons Attribution-NonCommercial 4.0 International (CC BY-NC 4.0)",
                    "Creative Commons Attribution-No Derivatives 4.0",
                    "http://arxiv.org/licenses/nonexclusive-distrib/1.0/",
                    "arXiv nonexclusive-distrib 1.0",
                    "All rights reserved.",
                    "closed",
                ],
            ),
            (
                Reading::Unrecognised,
                &[
                    "CC BY 4.0 International",
                    "Creative Commons Attribution 4.0",
                    "https://creativecommons.org/licenses/by/4.0/",
                    "http://creativecommons.org/publicdomain/zero/1.0/",
                    "MIT",
                    "CC-NC",
                    "CC-BY-4.0 or CC-BY-NC-4.0",
                    "CC BY 4.0 / CC BY-NC 4.0",
                    "CC 0",
                    "CC 0 / CC BY-NC 4.0",
                    "CC 0 1.0, CC BY-NC-ND 4.0",
                    "CC BY-NC 4.0 / CC 0 1.0",
                    "Creative Commons 0 / Creative Commons BY-NC",
                    "https://creativecommons.org/licenses/by-nc/4.0/ CC 0",
                    "CC-BY-4.0 (figures CC-BY-NC-4.0)",
                    "not CC-BY-NC-4.0",
                    "CC BY 4.0, no NC",
                    "no longer CC-BY-NC-4.0",
                    "All rights reserved except the abstract",
                    "open access",
                    "a letter from the publisher",
                    "libre",
                    "\u{958b}\u{653e}",
                ],
            ),
            (
                Reading::Unrecorded,
                &[
                    "",
                    "  ",
                    "unknown",
                    "n/a",
                    "N/A.",
                    "TBD",
                    "none",
                    "not recorded",
                    "-",
                    "?",
                ],
            ),
        ] {
            for text in texts {
                assert_eq!(read(Some(text)), reading, "{text:?}");
            }
        }
        assert_eq!(read(None), Reading::Unrecorded);
    }
}

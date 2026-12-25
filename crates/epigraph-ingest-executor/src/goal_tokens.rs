//! The tokens that make one workflow goal a different plan from another
//! worded the same way: dates, numbers, versions and ids (backlog b8dfc935).
//!
//! An embedding hardly moves when only such a token changes, so
//! [`crate::workflow_match`] compares them as text, beside the vectors.
//!
//! The comparison leans towards "different". Calling two goals the same folds
//! a new plan, and every outcome reported on it, into another plan's lineage;
//! calling them different only mints a second lineage. So a spelling is
//! normalized only where the reading is unambiguous, and anything else is
//! compared as written.

/// Characters that hold one token together inside a word (`2026-10-29`,
/// `1.4.2`, `ops/job_3`), and are punctuation at its ends.
const CONNECTORS: [char; 6] = ['-', '.', '/', ':', '_', ','];

const MONTHS: [&str; 12] = [
    "january",
    "february",
    "march",
    "april",
    "may",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
];

const WEEKDAYS: [&str; 7] = [
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
];

const TIME_UNITS: [&str; 7] = ["second", "minute", "hour", "day", "week", "month", "year"];

/// Counts written as words, from 2. "One" is left out: it is a pronoun as
/// often as a count.
const NUMBER_WORDS: [&str; 11] = [
    "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve",
];

/// Whether two goals carry the same distinguishing tokens, in any order.
///
/// # A token on one side only is a difference
///
/// "Publish the release notes" and "Publish the release notes for 1.4.2" do
/// not match, in either direction. Matching would be wrong both ways: the
/// general plan would collect the reports of one dated or numbered run, or a
/// one-off plan would become the lineage of the general one. The caller is
/// told only that a near-identical goal exists, and an agent that follows the
/// answer writes on the wrong plan. Not matching costs at most a second
/// lineage for a goal whose author added a detail that changed nothing.
///
/// Repeats count ("3 nodes, 3 disks, 5 racks" is not "3 nodes, 5 disks, 5
/// racks"), for the same reason.
///
/// # What it does not see
///
/// Order ("from 15 to 16" and "from 16 to 15" carry the same tokens), and any
/// difference that is not one of these tokens: a name, an environment, a
/// single letter or roman numeral ("track A", "phase II").
pub(crate) fn same_distinguishing_tokens(a: &str, b: &str) -> bool {
    distinguishing_tokens(a) == distinguishing_tokens(b)
}

/// The distinguishing tokens of `goal`, normalized and sorted, repeats kept.
///
/// * a date, in the forms [`date_at`] reads, as ISO 8601 (`2026-10-29`,
///   `2026-10`, and `--10-29` or `--10` without a year);
/// * a weekday name;
/// * a word holding a digit, lower-cased: without the `v` of a version or the
///   `PR` of a pull request number, without thousands separators, and with
///   the time unit it counts, if any (`30 days`, `30-day`);
/// * a count written as a word, two to twelve, as its digits;
/// * a word of eight or more hex letters (an id prefix that has no digit).
fn distinguishing_tokens(goal: &str) -> Vec<String> {
    let words = words(goal);
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < words.len() {
        if let Some((date, used)) = date_at(&words[i..]) {
            tokens.push(date);
            i += used;
            continue;
        }
        if let Some(mut token) = word_token(&words[i]) {
            if is_integer(&token) {
                if let Some(unit) = words.get(i + 1).and_then(|w| time_unit(w)) {
                    token = format!("{token} {unit}");
                    i += 1;
                }
            }
            tokens.push(token);
        }
        i += 1;
    }
    tokens.sort_unstable();
    tokens
}

/// `goal` cut into words, connectors kept inside a word and dropped at its
/// ends (but for the sign of a negative number). `10,000` becomes `10000`;
/// any other comma separates words.
fn words(goal: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in goal.split(|c: char| !c.is_alphanumeric() && !CONNECTORS.contains(&c)) {
        let word = raw.trim_matches(CONNECTORS);
        let negative = raw
            .strip_prefix('-')
            .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()));
        let sign = if negative { "-" } else { "" };
        if is_grouped_integer(word) {
            out.push(format!("{sign}{}", word.replace(',', "")));
            continue;
        }
        for (n, part) in word.split(',').enumerate() {
            let part = part.trim_matches(CONNECTORS);
            if !part.is_empty() {
                out.push(format!("{}{part}", if n == 0 { sign } else { "" }));
            }
        }
    }
    out
}

/// `1,000`, `12,345,678`: digits grouped in threes.
fn is_grouped_integer(word: &str) -> bool {
    let mut groups = word.split(',');
    let first = groups.next().unwrap_or_default();
    let rest: Vec<&str> = groups.collect();
    is_integer(first)
        && first.len() <= 3
        && !rest.is_empty()
        && rest.iter().all(|g| g.len() == 3 && is_integer(g))
}

fn is_integer(word: &str) -> bool {
    !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit())
}

/// The date `words` starts with, and how many words it takes: `2026-10-29`,
/// `2026/10/29`, `29-Oct-2026`, `2026-10`, `29 October 2026`, `29th of
/// October`, `Oct 29, 2026`, `October 2026`, `October`. A numeric date that
/// does not start with its year (`10/11/2026`) can be read two ways, so it is
/// left to be compared as written.
fn date_at(words: &[String]) -> Option<(String, usize)> {
    let word = |n: usize| words.get(n).map_or("", String::as_str);
    if let Some(date) = date_in_one_word(word(0)) {
        return Some((date, 1));
    }
    if let Some(d) = day(word(0)) {
        let at = if word(1).eq_ignore_ascii_case("of") {
            2
        } else {
            1
        };
        let m = month(word(at))?;
        return Some(match year(word(at + 1)) {
            Some(y) => (format!("{y}-{m:02}-{d:02}"), at + 2),
            None => (format!("--{m:02}-{d:02}"), at + 1),
        });
    }
    let m = month(word(0))?;
    if let Some(d) = day(word(1)) {
        return Some(match year(word(2)) {
            Some(y) => (format!("{y}-{m:02}-{d:02}"), 3),
            None => (format!("--{m:02}-{d:02}"), 2),
        });
    }
    if let Some(y) = year(word(1)) {
        return Some((format!("{y}-{m:02}"), 2));
    }
    // With no number beside it, "may" and "march" are verbs unless written
    // as names.
    let verb = matches!(word(0), "may" | "march" | "mar");
    (!verb).then(|| (format!("--{m:02}"), 1))
}

fn date_in_one_word(word: &str) -> Option<String> {
    let separator = if word.contains('/') { '/' } else { '-' };
    let parts: Vec<&str> = word.split(separator).collect();
    match parts[..] {
        [y, m, d] if year(y).is_some() => {
            let (m, d) = (month_number(m)?, day(d)?);
            Some(format!("{y}-{m:02}-{d:02}"))
        }
        [d, m, y] => {
            let (d, m, y) = (day(d)?, month(m)?, year(y)?);
            Some(format!("{y}-{m:02}-{d:02}"))
        }
        [y, m] => {
            let (y, m) = (year(y)?, month_number(m)?);
            Some(format!("{y}-{m:02}"))
        }
        _ => None,
    }
}

/// A year from 1900 to 2199.
fn year(word: &str) -> Option<&str> {
    let century = word.get(..2)?;
    (word.len() == 4 && is_integer(word) && matches!(century, "19" | "20" | "21")).then_some(word)
}

/// A day of the month, `5`, `05` or `5th`.
fn day(word: &str) -> Option<u32> {
    let lower = word.to_lowercase();
    let digits = ["st", "nd", "rd", "th"]
        .iter()
        .find_map(|s| lower.strip_suffix(s))
        .unwrap_or(&lower);
    if digits.len() > 2 || !is_integer(digits) {
        return None;
    }
    digits.parse().ok().filter(|d| (1..=31).contains(d))
}

fn month_number(word: &str) -> Option<u32> {
    if word.len() > 2 || !is_integer(word) {
        return None;
    }
    word.parse().ok().filter(|m| (1..=12).contains(m))
}

/// A month by name, or by its first three letters (`sept` too).
fn month(word: &str) -> Option<u32> {
    let lower = word.to_lowercase();
    let at = MONTHS
        .iter()
        .position(|m| lower == *m || lower == m[..3] || (lower == "sept" && *m == "september"))?;
    u32::try_from(at + 1).ok()
}

fn time_unit(word: &str) -> Option<&'static str> {
    let lower = word.to_lowercase();
    let singular = lower.strip_suffix('s').unwrap_or(&lower);
    TIME_UNITS.into_iter().find(|u| *u == singular)
}

/// The token one word is, or `None` for an ordinary word.
fn word_token(word: &str) -> Option<String> {
    let lower = word.to_lowercase();
    let singular = lower.strip_suffix('s').unwrap_or(&lower);
    if WEEKDAYS.contains(&singular) {
        return Some(singular.to_string());
    }
    if let Some(n) = NUMBER_WORDS.iter().position(|n| *n == lower) {
        return Some((n + 2).to_string());
    }
    if !lower.contains(char::is_numeric) {
        let hex_id = lower.len() >= 8 && lower.bytes().all(|b| b.is_ascii_hexdigit());
        return hex_id.then_some(lower);
    }
    // "v1.4.2" is "version 1.4.2", "PR-881" is "PR #881". Any other prefix is
    // part of the id: "Q3" is not "H3".
    let bare = ["prs", "pr", "v"]
        .iter()
        .find_map(|p| lower.strip_prefix(p))
        .map(|r| r.strip_prefix('-').unwrap_or(r))
        .filter(|r| r.starts_with(|c: char| c.is_ascii_digit()))
        .unwrap_or(&lower);
    if let Some((count, unit)) = bare.split_once('-') {
        if let (true, Some(unit)) = (is_integer(count), time_unit(unit)) {
            return Some(format!("{count} {unit}"));
        }
    }
    Some(bare.to_string())
}

#[cfg(test)]
mod tests {
    use super::{distinguishing_tokens, same_distinguishing_tokens};

    /// Each pair is one plan worded twice.
    #[test]
    fn the_same_tokens_in_another_form_or_order_agree() {
        for (a, b) in [
            // No token on either side.
            ("Rotate the signing keys", "Rotate signing keys"),
            // Dates.
            ("Report for 2026-10-29", "29 October 2026 report"),
            ("Report for 2026-10-29", "Report for October 29, 2026."),
            ("Report for 2026-10-29", "Report for the 29th of Oct 2026"),
            ("Report for 2026-10-29", "Report for 2026/10/29"),
            ("Report for 2026-10-29", "Report (29-Oct-2026)"),
            ("Report for 2026-10-05", "Report for Oct 5 2026"),
            ("Report for 2026-05-03", "report for 3 may 2026"),
            ("Totals for October 2026", "Totals for 2026-10"),
            ("Sweep of 29 October", "October 29th sweep"),
            ("The Monday sweep", "Sweep on Mondays"),
            // Numbers.
            ("Import 10,000 rows", "Import 10000 rows"),
            ("Keep three replicas", "Keep 3 replicas"),
            ("Keep logs for 30 days", "Apply a 30-day log retention"),
            ("Compact shards 4 and 9", "Compact shards 9, 4"),
            // Versions and ids.
            ("Deploy v1.4.2", "Deploy version 1.4.2."),
            ("Review PR #881", "Review PR-881"),
            ("Review PR881", "Review pull request 881"),
            ("Close item 3FA9C1D2", "Close item 3fa9c1d2"),
        ] {
            assert!(
                same_distinguishing_tokens(a, b) && same_distinguishing_tokens(b, a),
                "{a:?} {:?} / {b:?} {:?}",
                distinguishing_tokens(a),
                distinguishing_tokens(b)
            );
        }
    }

    /// Each pair is two plans, whatever the vectors say.
    #[test]
    fn different_tokens_disagree() {
        for (a, b) in [
            // Dates.
            ("Report for 2026-10-29", "Report for 2026-10-30"),
            ("Report for 29 October 2026", "Report for 29 October 2025"),
            ("Report for 3 October", "Report for 10 March"),
            ("The October report", "The November report"),
            ("The May report", "The March report"),
            ("The Monday sweep", "The Friday sweep"),
            // Two readings: compared as written.
            ("Report for 10/11/2026", "Report for 11 October 2026"),
            // Numbers.
            ("Keep 3 replicas", "Keep 5 replicas"),
            ("Keep three replicas", "Keep five replicas"),
            ("Import 1,000 rows", "Import 10,000 rows"),
            ("Shift the offset by 5", "Shift the offset by -5"),
            ("Keep logs for 30 days", "Keep logs for 30 weeks"),
            ("3 nodes, 3 disks, 5 racks", "3 nodes, 5 disks, 5 racks"),
            // Versions and ids.
            ("Deploy v1.4.2", "Deploy v1.4.3"),
            ("Deploy 1.4.2-rc", "Deploy 1.4.2-beta"),
            ("Review PR #881", "Review PR #882"),
            ("Close item 3fa9c1d2", "Close item 3fa9c1d3"),
            ("Close item deadbeef", "Close item cafebabe"),
            ("Plan for Q3", "Plan for H3"),
            ("Build ABC-12", "Build XYZ-12"),
            // One side only.
            ("Publish the notes", "Publish the notes for 1.4.2"),
            ("Report for October 2026", "Report for 29 October 2026"),
            ("Report for 29 October", "Report for 29 October 2026"),
        ] {
            assert!(
                !same_distinguishing_tokens(a, b) && !same_distinguishing_tokens(b, a),
                "{a:?} {:?} / {b:?} {:?}",
                distinguishing_tokens(a),
                distinguishing_tokens(b)
            );
        }
    }

    /// Ordinary words are not tokens, so they cannot keep a rewording apart.
    #[test]
    fn ordinary_words_carry_no_token() {
        for goal in [
            "Retry jobs that may fail and march on",
            "Step-by-step setup and/or repair, e.g. of one cache",
            "The facade faded; add a decade",
            "",
            " - , . / ",
        ] {
            assert_eq!(
                distinguishing_tokens(goal),
                Vec::<String>::new(),
                "{goal:?}"
            );
        }
    }
}

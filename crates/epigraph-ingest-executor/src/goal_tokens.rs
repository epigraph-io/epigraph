//! The tokens that make one workflow goal a different plan from another
//! worded the same way: dates, numbers with their units, versions and ids
//! (backlog b8dfc935).
//!
//! An embedding hardly moves when only such a token changes, so
//! [`crate::workflow_match`] compares them as text, beside the vectors.
//!
//! The comparison leans towards "different". Calling two goals the same folds
//! a new plan, and every outcome reported on it, into another plan's lineage;
//! calling them different only mints a second lineage. So two spellings are
//! read as one only where that is unambiguous, and anything else is compared
//! as written.

/// Characters that hold one token together inside a word (`2026-10-29`,
/// `1.4.2`, `ops/job_3`), and are punctuation at its ends.
const CONNECTORS: [char; 6] = ['-', '.', '/', ':', '_', ','];

/// Symbols that are part of the number they are written on (`$10`, `10%`).
const NUMBER_SYMBOLS: [char; 5] = ['%', '$', '\u{20ac}', '\u{a3}', '\u{a5}'];

/// Hyphens, dashes and minus signs read as `-`.
const DASHES: [char; 6] = [
    '\u{2010}', '\u{2011}', '\u{2012}', '\u{2013}', '\u{2212}', '\u{ff0d}',
];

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

/// Words that are a token by themselves, and what each is compared as.
const TOKEN_WORDS: &[(&str, &str)] = &[
    // Weekdays.
    ("monday", "monday"),
    ("mon", "monday"),
    ("tuesday", "tuesday"),
    ("tue", "tuesday"),
    ("tues", "tuesday"),
    ("wednesday", "wednesday"),
    ("wed", "wednesday"),
    ("thursday", "thursday"),
    ("thu", "thursday"),
    ("thur", "thursday"),
    ("thurs", "thursday"),
    ("friday", "friday"),
    ("fri", "friday"),
    ("saturday", "saturday"),
    ("sat", "saturday"),
    ("sunday", "sunday"),
    ("sun", "sunday"),
    // Numbers.
    ("zero", "0"),
    ("one", "1"),
    ("two", "2"),
    ("three", "3"),
    ("four", "4"),
    ("five", "5"),
    ("six", "6"),
    ("seven", "7"),
    ("eight", "8"),
    ("nine", "9"),
    ("ten", "10"),
    ("eleven", "11"),
    ("twelve", "12"),
    ("thirteen", "13"),
    ("fourteen", "14"),
    ("fifteen", "15"),
    ("sixteen", "16"),
    ("seventeen", "17"),
    ("eighteen", "18"),
    ("nineteen", "19"),
    ("twenty", "20"),
    ("thirty", "30"),
    ("forty", "40"),
    ("fifty", "50"),
    ("sixty", "60"),
    ("seventy", "70"),
    ("eighty", "80"),
    ("ninety", "90"),
    // Ordinals.
    ("first", "1st"),
    ("second", "2nd"),
    ("third", "3rd"),
    ("fourth", "4th"),
    ("fifth", "5th"),
    ("sixth", "6th"),
    ("seventh", "7th"),
    ("eighth", "8th"),
    ("ninth", "9th"),
    ("tenth", "10th"),
    ("eleventh", "11th"),
    ("twelfth", "12th"),
];

/// Units and scales written as words, singular, and what each is compared
/// as. Attached to a number before it; a token by themselves otherwise ("an
/// hour" is not "a day").
const UNIT_WORDS: &[(&str, &str)] = &[
    ("millisecond", "ms"),
    ("second", "second"),
    ("sec", "second"),
    ("minute", "minute"),
    ("min", "minute"),
    ("hour", "hour"),
    ("hourly", "hour"),
    ("hr", "hour"),
    ("day", "day"),
    ("daily", "day"),
    ("week", "week"),
    ("weekly", "week"),
    ("month", "month"),
    ("monthly", "month"),
    ("quarter", "quarter"),
    ("quarterly", "quarter"),
    ("year", "year"),
    ("yearly", "year"),
    ("%", "%"),
    ("percent", "%"),
    ("byte", "byte"),
    ("dollar", "dollar"),
    ("euro", "euro"),
    ("dozen", "dozen"),
    ("hundred", "hundred"),
    ("thousand", "thousand"),
    ("million", "million"),
    ("billion", "billion"),
    ("alpha", "alpha"),
    ("beta", "beta"),
    ("rc", "rc"),
];

/// Unit symbols of two letters or more, compared in the case they are written
/// in ("Mb" is not "MB"). Only after a number: "am" is also a verb.
const UNIT_SYMBOLS: &[&str] = &[
    "am", "pm", "ms", "us", "\u{b5}s", "ns", "kb", "mb", "gb", "tb", "pb", "kib", "mib", "gib",
    "tib", "bps", "kbps", "mbps", "gbps", "hz", "khz", "mhz", "ghz", "rps", "qps", "rpm", "nm",
    "um", "\u{b5}m", "mm", "cm", "km", "ug", "\u{b5}g", "mg", "kg", "ml", "mw", "kw", "kwh", "usd",
    "eur", "gbp",
];

/// The longest goal, in bytes, that is compared. A goal is a sentence or two;
/// a longer text matches nothing, so the work per goal is bounded.
pub const MAX_GOAL_BYTES: usize = 4096;

/// The most units joined to one number ("5 GB/s" has two). Any further ones go
/// into tokens of their own, so they still count.
const MAX_UNITS: usize = 4;

/// The distinguishing tokens of one goal. Two goals agree when these are
/// equal.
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
/// * Order, and so which thing a number belongs to: "from 15 to 16" and "from
///   16 to 15" carry the same tokens, as do "3 nodes, 5 disks" and "5 nodes,
///   3 disks".
/// * The word beside a number, unless it is a listed unit: "PR 12" and "issue
///   12", "5 lbs" and "5 oz".
/// * A comparison sign ("<5", ">5"), and the case of an id.
/// * Any difference that is not one of these tokens: a name, an environment,
///   a season, "half", a letter or roman numeral ("track A", "phase II").
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct GoalTokens(Vec<String>);

impl GoalTokens {
    /// The tokens of `goal`, normalized and sorted, repeats kept:
    ///
    /// * a date, in the forms [`date_at`] reads, as ISO 8601 (`2026-10-29`,
    ///   `2026-10`, and `--10-29` or `--10` without a year);
    /// * a weekday, a number or an ordinal written as a word;
    /// * a word holding a digit, in lower case: without the `v` of a version
    ///   or the `PR` of a pull request number, and without thousands
    ///   separators;
    /// * the units that follow a number, joined to it (`30-day` and `30
    ///   days`, `5 GB/s`), or a time or scale word on its own;
    /// * a word of eight or more hex letters (an id prefix with no digit).
    ///
    /// `None` for a goal longer than [`MAX_GOAL_BYTES`]: it is not compared,
    /// and so agrees with no other.
    pub(crate) fn of(goal: &str) -> Option<Self> {
        if goal.len() > MAX_GOAL_BYTES {
            return None;
        }
        let words = words(goal);
        let mut tokens = Vec::new();
        let mut i = 0;
        while i < words.len() {
            if let Some((date, used)) = date_at(&words[i..]) {
                tokens.push(date);
                i += used;
                continue;
            }
            let token = word_token(&words[i]);
            i += 1;
            let Some(mut token) = token else { continue };
            if is_number(&token) {
                let mut joined = 0;
                while let Some(unit) = words.get(i).and_then(|w| unit(w)) {
                    if joined == MAX_UNITS {
                        tokens.push(std::mem::take(&mut token));
                        joined = 0;
                    }
                    token.push(' ');
                    token.push_str(&unit);
                    joined += 1;
                    i += 1;
                }
            }
            tokens.push(token);
        }
        tokens.sort_unstable();
        Some(Self(tokens))
    }
}

/// `goal` cut into words. Connectors stay inside a word that holds a digit
/// and part any other (`mid-October`, `three-node`), and a number is parted
/// from the units written on it (`30-day`, `5GB/s`, `10%`).
fn words(goal: &str) -> Vec<String> {
    let goal = goal.replace(DASHES, "-");
    let mut out = Vec::new();
    for raw in goal.split(|c: char| {
        !c.is_alphanumeric() && !CONNECTORS.contains(&c) && !NUMBER_SYMBOLS.contains(&c)
    }) {
        let word = trimmed(raw);
        if is_grouped_integer(&word) {
            out.push(word.replace(',', ""));
            continue;
        }
        for part in word.split(',').map(trimmed) {
            if !part.contains(char::is_numeric) {
                match part.to_lowercase().as_str() {
                    "a.m" => out.push("am".to_string()),
                    "p.m" => out.push("pm".to_string()),
                    _ => out.extend(pieces(&part).map(str::to_string)),
                }
                continue;
            }
            let units_at = part
                .find(|c: char| c.is_alphabetic() || c == '%')
                .unwrap_or(part.len());
            let (number, units) = part.split_at(units_at);
            let number = number.trim_end_matches(CONNECTORS);
            if !number.is_empty() && pieces(units).all(|u| unit(u).is_some()) {
                out.push(number.to_string());
                out.extend(pieces(units).map(str::to_string));
            } else {
                out.push(part);
            }
        }
    }
    out
}

fn pieces(word: &str) -> impl Iterator<Item = &str> {
    word.split(CONNECTORS).filter(|p| !p.is_empty())
}

/// `raw` without the connectors at its ends, but for the sign and the leading
/// point of a number: `-5`, and `.5` as `0.5`.
fn trimmed(raw: &str) -> String {
    let word = raw.trim_matches(CONNECTORS);
    let lead = &raw[..raw.len() - raw.trim_start_matches(CONNECTORS).len()];
    let sign = match lead {
        "-" => "-",
        "." => "0.",
        "-." => "-0.",
        _ => "",
    };
    if word.starts_with(|c: char| c.is_numeric() || NUMBER_SYMBOLS.contains(&c)) {
        format!("{sign}{word}")
    } else {
        word.to_string()
    }
}

/// `1,000`, `-12,345,678`, `$1,000`: digits grouped in threes.
fn is_grouped_integer(word: &str) -> bool {
    let word = word.trim_start_matches(|c: char| c == '-' || NUMBER_SYMBOLS.contains(&c));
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

/// Anything that counts: `5`, `-1.5`, `10:30`, `5-10`, `$10`.
fn is_number(token: &str) -> bool {
    token.contains(char::is_numeric) && !token.contains(char::is_alphabetic)
}

/// The unit `word` is, right after a number: a listed one, or any single
/// letter but the article "a", in the case it is written in.
fn unit(word: &str) -> Option<String> {
    let known = match word {
        "s" => Some("second"),
        "h" => Some("hour"),
        "d" => Some("day"),
        "w" => Some("week"),
        _ => listed(UNIT_WORDS, word),
    };
    if let Some(known) = known {
        return Some(known.to_string());
    }
    let letter = word != "a" && word.chars().count() == 1 && word.chars().all(char::is_alphabetic);
    (letter || UNIT_SYMBOLS.contains(&word.to_lowercase().as_str())).then(|| word.to_string())
}

/// What `word`, singular or plural, is compared as.
fn listed(table: &[(&'static str, &'static str)], word: &str) -> Option<&'static str> {
    let lower = word.to_lowercase();
    let find = |w: &str| table.iter().find(|(from, _)| *from == w).map(|(_, to)| *to);
    find(&lower).or_else(|| find(lower.strip_suffix('s')?))
}

/// The date `words` starts with, and how many words it takes: `2026-10-29`,
/// `2026/10/29`, `29-Oct-2026`, `2026-10`, `29 October 2026`, `29th of
/// October`, `Oct 29, 2026`, `October 2026`, `October`. A numeric date that
/// does not start with its year (`10/11/2026`) can be read two ways, so it is
/// left to be compared as written.
///
/// "May" and "march" are always months here: taking the verb for a month only
/// misses a match.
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
    Some((format!("--{m:02}"), 1))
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

/// The token one word is, or `None` for an ordinary word.
fn word_token(word: &str) -> Option<String> {
    if let Some(token) = listed(TOKEN_WORDS, word).or_else(|| listed(UNIT_WORDS, word)) {
        return Some(token.to_string());
    }
    let lower = word.to_lowercase();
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
    Some(bare.to_string())
}

#[cfg(test)]
mod tests {
    use super::{MAX_GOAL_BYTES, MAX_UNITS};

    fn tokens(goal: &str) -> Vec<String> {
        super::GoalTokens::of(goal).expect("within the bound").0
    }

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
            ("Set up a three-node cluster", "Cluster of 3 nodes, set up"),
            ("Write the two-week plan", "Write the plan for 2 weeks"),
            ("Raise the limit to .5", "Raise the limit to 0.5"),
            ("Shift by -5", "Shift by \u{2212}5"),
            ("Free 5 GB/s", "Free 5GB/s"),
            ("Run at 3 pm", "Run at 3 p.m."),
            ("Cut cost by 10%", "Cut cost by 10 percent"),
            ("The daily sweep", "Sweep every day"),
            ("Compact shards 4 and 9", "Compact shards 9, 4"),
            // Versions and ids.
            ("Deploy v1.4.2", "Deploy version 1.4.2."),
            ("Review PR #881", "Review PR-881"),
            ("Review PR881", "Review pull request 881"),
            ("Close item 3FA9C1D2", "Close item 3fa9c1d2"),
        ] {
            assert!(
                tokens(a) == tokens(b),
                "{a:?} {:?} / {b:?} {:?}",
                tokens(a),
                tokens(b)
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
            // The review's pairs: parts of a hyphenated or slashed word,
            ("Run a three-node cluster", "Run a five-node cluster"),
            ("Write the two-week plan", "Write the six-week plan"),
            (
                "Send the mid-October report",
                "Send the mid-November report",
            ),
            (
                "Close the October/November books",
                "Close the January/February books",
            ),
            (
                "Cover the Monday-Tuesday shift",
                "Cover the Thursday-Friday shift",
            ),
            // units and symbols,
            ("Run the backup at 3 am", "Run the backup at 3 pm"),
            ("Run the backup at 3am", "Run the backup at 3 pm"),
            ("Wait 1.5 hours", "Wait 1.5 days"),
            ("Wait 30 ms", "Wait 30 s"),
            ("Allow 5 GB per user", "Allow 5 TB per user"),
            ("Allow 5 Mb per user", "Allow 5 MB per user"),
            ("Allow 5 GB/s", "Allow 5 GB/min"),
            ("Heat it to 90 C", "Heat it to 90 F"),
            ("Cut cost by 10%", "Cut cost by $10"),
            ("Cut cost by 10%", "Cut cost by 10"),
            ("Move 5 to 10 days out", "Move 5 to 10 weeks out"),
            ("Take 5-10 days", "Take 5-10 weeks"),
            // points and signs,
            ("Set the limit to .5", "Set the limit to 5"),
            ("Shift by \u{2212}5", "Shift by 5"),
            ("Book -$5", "Book $5"),
            // and numbers and dates as words.
            ("Seat fifteen guests", "Seat twenty guests"),
            ("Seat a hundred guests", "Seat a thousand guests"),
            ("Keep one replica", "Keep two replicas"),
            ("Finish within an hour", "Finish within a day"),
            ("Plan the first quarter", "Plan the third quarter"),
            ("Report for tue", "Report for thu"),
            ("report for may", "report for march"),
            ("Release 1.4.2 beta", "Release 1.4.2 rc"),
            (
                "Move 3 thousand and 5 million",
                "Move 5 thousand and 3 million",
            ),
            // One side only.
            ("Publish the notes", "Publish the notes for 1.4.2"),
            ("Report for October 2026", "Report for 29 October 2026"),
            ("Report for 29 October", "Report for 29 October 2026"),
        ] {
            assert!(
                tokens(a) != tokens(b),
                "{a:?} {:?} / {b:?} {:?}",
                tokens(a),
                tokens(b)
            );
        }
    }

    /// What the rule is documented not to see. A pair that starts to differ
    /// belongs in the list above, and out of the documentation.
    #[test]
    fn the_documented_limits_hold() {
        for (a, b) in [
            ("Migrate from 15 to 16", "Migrate from 16 to 15"),
            ("Add 3 nodes and 5 disks", "Add 5 nodes and 3 disks"),
            ("Fix PR 12", "Fix issue 12"),
            ("Keep over >5 copies", "Keep under <5 copies"),
            ("Run track A", "Run track B"),
        ] {
            assert_eq!(tokens(a), tokens(b), "{a:?} / {b:?}");
        }
    }

    /// Ordinary words are not tokens, so they cannot keep a rewording apart.
    #[test]
    fn ordinary_words_carry_no_token() {
        for goal in [
            "Retry jobs that might fail and carry on",
            "Step-by-step setup and/or repair, e.g. of a cache",
            "I am in $HOME; as is the team",
            "The facade faded; add a decade",
            "",
            " - , . / ",
        ] {
            assert!(tokens(goal).is_empty(), "{goal:?} {:?}", tokens(goal));
        }
    }

    /// A long run of units is cut into short tokens, and none of it is lost.
    #[test]
    fn a_long_run_of_units_stays_in_short_tokens() {
        let units = (MAX_GOAL_BYTES - 1) / 2;
        let found = tokens(&format!("5{}", " C".repeat(units)));
        assert_eq!(found.len(), units.div_ceil(MAX_UNITS));
        let joined = |t: &String| t.matches('C').count();
        assert!(found.iter().all(|t| joined(t) <= MAX_UNITS));
        assert_eq!(found.iter().map(joined).sum::<usize>(), units);

        let run = format!("Wait 5{}", " C".repeat(MAX_UNITS));
        assert_ne!(tokens(&format!("{run} GB")), tokens(&format!("{run} TB")));
    }

    #[test]
    fn a_goal_over_the_length_bound_has_no_tokens_to_compare() {
        let at = "x".repeat(MAX_GOAL_BYTES);
        assert!(super::GoalTokens::of(&at).is_some());
        assert!(super::GoalTokens::of(&format!("{at}x")).is_none());
    }
}

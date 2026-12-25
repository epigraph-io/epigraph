//! The atomicity heuristic: is a claim already one atomic proposition?
//!
//! `decompose_claims` (epigraph-cli) skips claims this accepts, so they never
//! get a `decomposes_to` edge and stay in the undecomposed population. The
//! operator ruled (2026-10-14, backlog `5e1debbc`) that such claims are
//! TERMINAL by policy: not a backlog and not a defect. The MCP tool
//! `query_undecomposed_claims` flags them with the same function, so the two
//! surfaces cannot disagree about which rows are atomic.
//!
//! [`conjunct_screen`] is the finer measure: an estimated count of
//! independent assertions per claim, a warning everywhere but in the one gated
//! refusal below. `looks_atomic` decides what `decompose_claims` skips by
//! default; the screen decides what is reported as compound (the
//! `submit_claim` and `ingest_document` warnings, the `screen_claim_atomicity`
//! and `query_compound_claims` MCP tools, the `atomicity_sweep` label and
//! `decompose_claims --redecompose`). A claim can look atomic and still screen
//! compound ("X rose, but Y fell.").
//!
//! **The screen refuses a write in one case only** (backlog `40cdb432`):
//! `epigraph_engine::contradiction_guard`, when the server runs
//! `EPIGRAPH_CONTRADICT_COMPOUND_GUARD=refuse`, refuses a `contradicts` or
//! `refutes` edge (MCP `link_epistemic`, REST `POST /api/v1/edges`) onto a
//! target that screens compound and has no in-force `decomposes_to` children,
//! before anything is written. Under the default, `warn`, the edge is written
//! and the response flags it (`partial_contradiction_risk`). No other surface
//! refuses anything on the screen; the remedy for a refusal is to decompose
//! the target and aim at the atom actually disputed.
//!
//! **[`conjunct_screen`] is the one canonical conjunct count** (backlog
//! `74580d03`): every surface that reports a count of a claim's independent
//! assertions reports `ConjunctScreen::conjunct_count`, including
//! `query_undecomposed_claims`' `conjunct_estimate` field (kept under that
//! name for compatibility).
//!
//! [`conjunct_estimate`] (backlog `72850d43`) is an older, independent counter
//! with its own rules (finite-verb coordination, enumerations,
//! `respectively`). It no longer sets any reported count: its matched rules
//! are served only as DIAGNOSTIC signals (`query_undecomposed_claims`'
//! `conjunct_signals`), which may fire on a text the screen counts as one
//! assertion. Neither changes what [`looks_atomic`] decides.

/// Longest claim, in Unicode scalar values, that [`looks_atomic`] may call
/// atomic. Chosen by the operator brief (2026-09-24): "one sentence and ≤ 160
/// chars".
pub const ATOMIC_MAX_CHARS: usize = 160;

/// Number of sentences in `text`, by a deliberately simple rule.
///
/// A boundary is either
/// * a run of `.` `!` `?` (plus any closing quote/bracket), followed by
///   whitespace, followed by an uppercase letter, a digit, or an opening
///   quote/bracket; or
/// * a line break between two non-blank lines (bullet lists, pasted notes).
///
/// It errs toward COUNTING a boundary: `"Dr. Smith"` and `"e.g. The"` read as
/// two sentences. That direction only sends a claim to the LLM that could have
/// been skipped; the opposite error would silently skip a compound claim.
/// Decimals (`3.5`) and dotted identifiers (`epigraph.io`) never count, because
/// no whitespace follows the dot.
pub fn sentence_count(text: &str) -> usize {
    count_sentences(text, false)
}

/// Abbreviations after which the screen does not cut a sentence, lower-cased
/// and with their dots. Kept to words that rarely end a sentence: `etc.` and
/// single initials are left out on purpose. `al.` counts only after `et`, and
/// `cf.` only lower-case (`Cf.` is californium). The
/// [`LABEL_ABBREVIATIONS`] are here too, under their own rule.
const SCREEN_ABBREVIATIONS: [&str; 25] = [
    "sec.", "secs.", "fig.", "figs.", "eq.", "eqs.", "eqn.", "eqns.", "ref.", "refs.", "tab.",
    "vol.", "ch.", "e.g.", "i.e.", "al.", "vs.", "approx.", "ca.", "cf.", "resp.", "viz.", "dr.",
    "prof.", "pp.",
];

/// The [`SCREEN_ABBREVIATIONS`] that are also words or symbols that end real
/// sentences: `30 sec.`, `by vol.`, `2 eq.` (equivalents), `Ca.` (calcium).
/// The screen keeps the sentence whole after one of these only when a label
/// follows it: a number (`Sec. 4`, `Eq. (2)`, `ca. 30 nm`) or a roman
/// numeral (`Sec. III`).
const LABEL_ABBREVIATIONS: [&str; 7] = ["sec.", "secs.", "vol.", "ch.", "ca.", "eq.", "eqs."];

/// Whether what follows the `.` at `chars[dot]` (after spaces) is a label: a
/// digit, `(` and a digit, or a roman numeral standing alone.
fn label_follows(chars: &[char], dot: usize) -> bool {
    let mut k = dot + 1;
    while k < chars.len() && chars[k].is_whitespace() {
        k += 1;
    }
    match chars.get(k) {
        Some(c) if c.is_ascii_digit() => true,
        Some('(') => chars.get(k + 1).is_some_and(char::is_ascii_digit),
        Some(_) => {
            let mut e = k;
            while e < chars.len() && matches!(chars[e], 'I' | 'V' | 'X' | 'L' | 'C') {
                e += 1;
            }
            e > k && !chars.get(e).is_some_and(|c| c.is_alphanumeric())
        }
        None => false,
    }
}

/// Characters in the longest of [`SCREEN_ABBREVIATIONS`], its dot included.
/// They are all ASCII, so bytes are characters.
const LONGEST_SCREEN_ABBREVIATION: usize = {
    let mut longest = 0;
    let mut i = 0;
    while i < SCREEN_ABBREVIATIONS.len() {
        assert!(SCREEN_ABBREVIATIONS[i].is_ascii());
        if SCREEN_ABBREVIATIONS[i].len() > longest {
            longest = SCREEN_ABBREVIATIONS[i].len();
        }
        i += 1;
    }
    longest
};

/// Whether the `.` at `chars[dot]` ends one of [`SCREEN_ABBREVIATIONS`].
fn ends_screen_abbreviation(chars: &[char], dot: usize) -> bool {
    is_screen_abbreviation(chars[..dot].iter().rev().copied(), || {
        label_follows(chars, dot)
    })
}

/// [`ends_screen_abbreviation`] for a `.` with `before` in front of it, read
/// BACKWARDS from the `.`.
///
/// It reads at most [`LONGEST_SCREEN_ABBREVIATION`] characters, and after `al.`
/// also the whitespace before it and three more. No two dots share that
/// whitespace, so all the dots of a text together read a number of characters
/// linear in its length.
fn is_screen_abbreviation(
    mut before: impl Iterator<Item = char>,
    label_follows: impl FnOnce() -> bool,
) -> bool {
    let mut reversed = vec!['.'];
    let mut previous = before.next();
    while let Some(c) = previous.filter(|c| c.is_alphabetic() || *c == '.') {
        if reversed.len() == LONGEST_SCREEN_ABBREVIATION {
            // Longer than every entry; lower-casing never drops a character.
            return false;
        }
        reversed.push(c);
        previous = before.next();
    }
    let written: String = reversed.iter().rev().collect();
    let word = written.to_lowercase();
    if !SCREEN_ABBREVIATIONS.contains(&word.as_str()) {
        return false;
    }
    if LABEL_ABBREVIATIONS.contains(&word.as_str()) {
        return label_follows();
    }
    if word == "cf." {
        return written == "cf.";
    }
    if word != "al." {
        return true;
    }
    // `et al.`: the word before must be `et`.
    while previous.is_some_and(char::is_whitespace) {
        previous = before.next();
    }
    matches!(previous, Some('t' | 'T'))
        && matches!(before.next(), Some('e' | 'E'))
        && !before.next().is_some_and(char::is_alphabetic)
}

/// Capitalised words whose following single letter is a name of its own
/// (`Group B.`, `Vitamin D.`), so a `.` after that letter ends a sentence. Only
/// a second guard: [`ends_middle_initial`] already asks for evidence that a
/// person is named.
const LETTER_LABEL_WORDS: [&str; 16] = [
    "appendix",
    "arm",
    "class",
    "figure",
    "grade",
    "group",
    "hepatitis",
    "panel",
    "part",
    "phase",
    "protein",
    "sample",
    "site",
    "table",
    "type",
    "vitamin",
];

/// Titles that say a person follows.
const PERSON_TITLES: [&str; 6] = ["dr", "prof", "professor", "mr", "mrs", "ms"];

/// Most initials [`ends_middle_initial`] walks back over. A longer run is not
/// a name.
const MAX_INITIALS: usize = 4;

/// Words that open a sentence far more often than they are a surname.
const SENTENCE_OPENERS: [&str; 16] = [
    "a", "after", "all", "an", "both", "but", "for", "however", "in", "it", "no", "the", "these",
    "they", "this", "we",
];

/// Whether the `.` at `chars[dot]` ends a MIDDLE initial (`Dr. Ada B. Clarke`,
/// `Ada B. C. Dunne`): one capital letter between a capitalised name and a
/// capitalised word or another initial, WITH evidence that a person is named.
/// The evidence is a [`PERSON_TITLES`] word right before the name, or a second
/// initial.
///
/// Without it the boundary stays, because `Plan B. Costs doubled` has the same
/// shape as a name: so `the Batch B.`, `heated by Kiln A.`, and also `by Ada B.
/// Clarke`, all cut. So do a unit or symbol (`300 K. The`), an initial after a
/// lower-case word, a [`LETTER_LABEL_WORDS`] name, a [`SENTENCE_OPENERS`] word
/// after it, a name that opens the text, and a run of more than
/// [`MAX_INITIALS`] initials.
fn ends_middle_initial(chars: &[char], dot: usize) -> bool {
    let is_initial = |dot: usize| {
        dot >= 3
            && chars[dot] == '.'
            && chars[dot - 1].is_uppercase()
            && chars[dot - 2] == ' '
            && chars[dot - 3] != ' '
    };
    // Where the word that ends before `end` starts.
    let word_start = |end: usize| {
        chars[..end]
            .iter()
            .rposition(|c| !c.is_alphabetic())
            .map_or(0, |p| p + 1)
    };
    let text = |from: usize, to: usize| chars[from..to].iter().collect::<String>().to_lowercase();

    // Back over the initials before this one, to the end of the name.
    let mut first = dot;
    let mut initials = 0;
    while is_initial(first) {
        initials += 1;
        if initials > MAX_INITIALS {
            return false;
        }
        first -= 3;
        if chars[first] != '.' {
            break;
        }
    }
    let name_end = first + 1;
    if initials == 0 || chars[first] == '.' {
        return false;
    }
    let start = word_start(name_end);
    let name = &chars[start..name_end];
    if start == 0
        || name.len() < 2
        || !name[0].is_uppercase()
        || !name[1..].iter().all(|c| c.is_lowercase())
        || LETTER_LABEL_WORDS.contains(&text(start, name_end).as_str())
    {
        return false;
    }
    let next: String = chars[dot + 1..]
        .iter()
        .skip_while(|c| c.is_whitespace())
        .take_while(|c| c.is_alphabetic())
        .collect();
    if !next.starts_with(char::is_uppercase)
        || SENTENCE_OPENERS.contains(&next.to_lowercase().as_str())
    {
        return false;
    }
    // Another initial right after this one counts as the second.
    let another_follows = next.chars().count() == 1
        && chars[dot + 1..]
            .iter()
            .skip_while(|c| c.is_whitespace())
            .nth(1)
            == Some(&'.');
    let mut lead_end = start - 1;
    if chars[start - 1] == ' ' && lead_end > 0 && chars[lead_end - 1] == '.' {
        lead_end -= 1; // `Dr. Ada B. Clarke`
    }
    initials > 1
        || another_follows
        || PERSON_TITLES.contains(&text(word_start(lead_end), lead_end).as_str())
}

/// [`sentence_count`], or with `skip_abbreviations` the screen's count, which
/// does not cut after a [`SCREEN_ABBREVIATIONS`] word or a middle initial.
fn count_sentences(text: &str, skip_abbreviations: bool) -> usize {
    cut_sentences(text, skip_abbreviations).len()
}

/// `text` cut at the boundaries [`count_sentences`] counts. The one place that
/// decides them, so whatever reads the pieces agrees with the count.
fn cut_sentences(text: &str, skip_abbreviations: bool) -> Vec<String> {
    let chars: Vec<char> = text.trim().chars().collect();
    let mut out = Vec::new();
    if chars.is_empty() {
        return out;
    }
    let closing = |c: char| matches!(c, '"' | '\'' | ')' | ']' | '\u{201d}' | '\u{2019}');
    let opening = |c: char| matches!(c, '"' | '\'' | '(' | '[' | '\u{201c}' | '\u{2018}');
    let mut start = 0;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if matches!(c, '.' | '!' | '?') {
            let mut j = i + 1;
            while j < chars.len() && (matches!(chars[j], '.' | '!' | '?') || closing(chars[j])) {
                j += 1;
            }
            let mut k = j;
            while k < chars.len() && chars[k].is_whitespace() {
                k += 1;
            }
            let abbreviation = skip_abbreviations
                && c == '.'
                && (ends_screen_abbreviation(&chars, i) || ends_middle_initial(&chars, i));
            if k > j && k < chars.len() && !abbreviation {
                let next = chars[k];
                if next.is_uppercase() || next.is_ascii_digit() || opening(next) {
                    out.push(chars[start..j].iter().collect());
                    // The whitespace run is consumed: a newline inside it must
                    // not count the same boundary twice.
                    start = k;
                    i = k;
                    continue;
                }
            }
            i = j;
        } else if c == '\n' {
            // A line break between non-blank lines is a boundary.
            let mut k = i + 1;
            while k < chars.len() && chars[k].is_whitespace() {
                k += 1;
            }
            if k < chars.len() {
                out.push(chars[start..i].iter().collect());
                start = k;
            }
            i = k;
        } else {
            i += 1;
        }
    }
    out.push(chars[start..].iter().collect());
    out
}

/// Whether `content` is already atomic enough that decomposing it would spend
/// an LLM call to get the claim back unchanged: exactly one sentence (see
/// [`sentence_count`]) and at most [`ATOMIC_MAX_CHARS`] characters.
///
/// This is the ONE definition of the heuristic; `decompose_claims`' eligibility
/// filter and its report (`epigraph_cli::decompose`, via a re-export) and the
/// `looks_atomic` flag on `query_undecomposed_claims` all call it.
pub fn looks_atomic(content: &str) -> bool {
    sentence_count(content) <= 1 && content.trim().chars().count() <= ATOMIC_MAX_CHARS
}

/// The label the compound-atom sweep (`epigraph-cli`'s `atomicity_sweep`)
/// puts on a current atom (the target of a `decomposes_to` edge, with no
/// in-force `decomposes_to` children of its own) that [`conjunct_screen`]
/// calls compound, and takes off one that no longer qualifies.
pub const COMPOUND_ATOM_LABEL: &str = "compound-atom";

/// The [`ConjunctScreen::conjunct_count`] at which a claim screens compound.
pub const COMPOUND_MIN_CONJUNCTS: usize = 2;

/// What [`conjunct_screen`] counted in one claim's text.
///
/// The components are reported, not only the total, so a caller can see WHY a
/// claim screened compound: a narrative protocol or postmortem claim is
/// legitimately long, and the screen is a warning and a discovery key. It
/// refuses nothing except under `EPIGRAPH_CONTRADICT_COMPOUND_GUARD=refuse`
/// (the one gated refusal, described in the module doc).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct ConjunctScreen {
    /// Sentences, by [`sentence_count`]'s boundaries except one right after
    /// a common abbreviation (`Sec.`, `Fig.`, `Eq.`, `Ref.`, `e.g.`, `i.e.`,
    /// `et al.`, `vs.`, `approx.` and a few more): `"As shown in Sec. III, X
    /// holds."` is one sentence here. Neither does a middle initial end one
    /// where a person is clearly named (`Dr. Ada B. Clarke`,
    /// `Ada B. C. Dunne`). [`sentence_count`] itself, and so
    /// [`looks_atomic`], still cut there.
    ///
    /// 0 for a text that is only a title: a Markdown heading line that reads as
    /// a title, and a leading `⟦document/section⟧` breadcrumb, assert nothing
    /// and no component counts them. A heading line that may assert something
    /// (`# Yield rose, but cost doubled.`) counts like any other text.
    pub sentences: usize,
    /// Joins inside a sentence that start another independent clause: a `;`,
    /// or a comma followed by `and`, `but`, `yet`, `so`, `while`, `whereas`,
    /// `although`, `though` or `which`, or `whereas` alone. A `, and` that
    /// closes a comma list (`A, B, and C`) is not a join.
    pub clause_joins: usize,
    /// Distinct numeric quantities. They raise
    /// [`ConjunctScreen::conjunct_count`] only under
    /// [`VALUE_LIST_IS_ONE_ASSERTION`]'s rule.
    ///
    /// ONE quantity each: a range written with a dash (`3-5 nm`, `3−5 nm`), a
    /// product or dimension (`2×1`, `3 x 4 mm`), scientific notation
    /// (`1.625 × 10^4`, `2.3×10^-9`), and a value with its uncertainty
    /// (`78 ± 14%`, `1.12 +/- 0.02`).
    ///
    /// NONE: a number glued to a letter (`CO2`, `Q3`, `v1.2`, `COVID-19`, the
    /// exponent of `1.6e-4`), an exponent after `^` (`cm^-1`), a bare
    /// four-digit year (1800 to 2199), a figure, equation, section, table or
    /// reference number (`Fig. 3`, `Eq. (4)`), and bracketed notation: surface
    /// and crystallographic names (`Si(100)−2×1`, `c(4×2)`, `(111)`, `[110]`)
    /// and square-bracket citations (`[12, 14]`). A short parenthesised number
    /// that is none of these (`(1)`, `(12)`) still counts.
    pub quantities: usize,
    /// The estimated number of independent assertions:
    /// `sentences + clause_joins`, or `ceil(quantities / 2)` when that is
    /// larger and the numbers are not all in one list of values (see
    /// [`VALUE_LIST_IS_ONE_ASSERTION`]). Never below
    /// [`ConjunctScreen::sentences`].
    pub conjunct_count: usize,
}

impl ConjunctScreen {
    /// `conjunct_count >= COMPOUND_MIN_CONJUNCTS`.
    pub fn is_compound(&self) -> bool {
        self.conjunct_count >= COMPOUND_MIN_CONJUNCTS
    }
}

/// Words that, after a comma, start an independent clause.
const CLAUSE_CONNECTORS: [&str; 9] = [
    "and", "but", "yet", "so", "while", "whereas", "although", "though", "which",
];

/// Whether numbers under ONE predicate make one assertion, however many there
/// are: a list of values from one measurement (`"A scored 0.8, B 0.7 and C
/// 0.4"`), an interval, a formula, and also UNLIKE quantities with nothing
/// joining them (`"held 12 mg iron at 7.4 pH for 3 days"`).
///
/// This is the one place that decides it. `true`: quantities raise
/// [`ConjunctScreen::conjunct_count`] unless every sentence
/// [`has_one_predicate_for_its_numbers`]. `false`: every pair of distinct
/// quantities counts as an assertion, whatever the sentence says about them.
const VALUE_LIST_IS_ONE_ASSERTION: bool = true;

/// The assertions that `quantities` numbers in `text` amount to: 0 when they
/// add none of their own ([`VALUE_LIST_IS_ONE_ASSERTION`]).
fn quantity_assertions(text: &str, quantities: usize) -> usize {
    // One or two make at most one assertion, which the sentence count holds.
    if quantities < 3 {
        return 0;
    }
    if VALUE_LIST_IS_ONE_ASSERTION
        && cut_sentences(text, true)
            .iter()
            .all(|sentence| has_one_predicate_for_its_numbers(sentence))
    {
        return 0;
    }
    // One fact often carries two numbers: a change from one value to another,
    // a comparison, a range written in words.
    quantities.div_ceil(2)
}

/// Words that can join a second clause to a sentence. `after`, `before`,
/// `since`, `until` and `as` join nothing right before a number (`after 20
/// min`). Relative pronouns are left out: `, which` is a clause join already.
const JOINERS: [&str; 29] = [
    "and",
    "or",
    "but",
    "nor",
    "yet",
    "so",
    "then",
    "plus",
    "while",
    "whereas",
    "although",
    "though",
    "because",
    "when",
    "whenever",
    "if",
    "unless",
    "once",
    "until",
    "since",
    "after",
    "before",
    "as",
    "&",
    "whilst",
    "however",
    "hence",
    "thus",
    "therefore",
];

/// Prepositions, articles and approximators: words that cannot be a verb.
const VALUE_LEADS: [&str; 26] = [
    "the", "a", "an", "of", "at", "in", "on", "to", "from", "by", "with", "for", "per", "under",
    "over", "above", "below", "between", "within", "across", "about", "around", "roughly",
    "nearly", "only", "versus",
];

/// Prepositions whose object may close a value (`8 nm on sand`).
const OBJECT_PREPOSITIONS: [&str; 13] = [
    "of", "in", "on", "at", "to", "from", "by", "with", "for", "per", "within", "under", "between",
];

/// Prepositions that open an introductory phrase (`On the harbour set, …`) and
/// never a clause.
const INTRODUCTIONS: [&str; 8] = ["on", "in", "at", "for", "with", "under", "by", "across"];

/// Two-letter words that are not a unit after a number.
const TWO_LETTER_WORDS: [&str; 26] = [
    "is", "am", "be", "do", "go", "we", "he", "it", "me", "us", "my", "no", "so", "if", "in", "on",
    "at", "by", "to", "of", "or", "as", "an", "up", "ox", "ax",
];

/// A word of a sentence, as [`has_one_predicate_for_its_numbers`] reads it.
/// `word` is lower-cased and trimmed of punctuation.
struct ValueToken {
    raw: String,
    word: String,
}

impl ValueToken {
    /// A number, with whatever is glued to it: `0.8`, `+0.09`, `47.9%`, `10K`.
    fn is_value(&self) -> bool {
        self.word.starts_with(|c: char| c.is_ascii_digit())
    }

    /// `=`, `±`, `<`: no letter and no digit.
    fn is_symbol(&self) -> bool {
        self.word.is_empty()
    }

    fn is_capitalised(&self) -> bool {
        self.raw.starts_with(char::is_uppercase)
    }

    fn is_lead(&self) -> bool {
        VALUE_LEADS.contains(&self.word.as_str())
    }

    /// Reads as a unit of measure by its shape alone: `K`, `nm`, `kDa`,
    /// `m/s`. A whole word (`days`, `mice`) does not.
    fn is_unit(&self) -> bool {
        let letters = self.word.chars().count();
        letters == 1
            || (letters == 2 && !TWO_LETTER_WORDS.contains(&self.word.as_str()))
            || self.word == "percent"
            || self.word.contains('/')
            || (self.raw.starts_with(char::is_lowercase) && self.raw.contains(char::is_uppercase))
    }
}

/// What the part of a sentence before a joiner says about its values, for the
/// parts after it to repeat.
#[derive(Default)]
struct ValuesSoFar {
    /// Words right after a number: `mice` in `3 mice`. Not after a number that
    /// is part of a name: `draws` in `Pump 1 draws` may be a verb.
    counted: std::collections::HashSet<String>,
    /// Whether a lower-case content word was seen. Without one, capitals say
    /// nothing (`THE VALVE FAILS`, `Valve Fails`).
    lower_case_text: bool,
}

impl ValuesSoFar {
    fn read(&mut self, part: &[ValueToken]) {
        for (i, t) in part.iter().enumerate() {
            if t.word.len() > 3 && t.raw.starts_with(char::is_lowercase) && !t.is_lead() {
                self.lower_case_text = true;
            }
            let names_something = i > 0 && {
                let before = &part[i - 1];
                before.is_capitalised() && !before.is_lead()
            };
            if !t.is_value() || names_something {
                continue;
            }
            if let Some(next) = part.get(i + 1).filter(|next| !next.is_lead()) {
                self.counted.insert(next.word.clone());
            }
        }
    }

    /// Whether `part`, which stands after a joiner, is one more value and
    /// nothing else: an optional label of capitalised words (`MetaScan F`), a
    /// number, its unit, and more values behind prepositions (`55 ± 9% at 350
    /// K`). One word may follow the last preposition, as its object (`8 nm on
    /// sand`). Any other word may be a verb (`8 nm on sand cracks`), so the
    /// answer is no.
    fn continued_by(&self, part: &[ValueToken]) -> bool {
        let mut i = 0;
        while part.get(i).is_some_and(|t| {
            t.is_lead()
                || t.is_symbol()
                || (self.lower_case_text && t.is_capitalised() && !t.is_value())
        }) {
            i += 1;
        }
        let mut after_value = false;
        while let Some(t) = part.get(i) {
            if t.is_value() {
                after_value = true;
            } else if t.is_symbol()
                || (after_value
                    && (t.is_unit() || (self.counted.contains(&t.word) && !reads_as_verb(&t.word))))
            {
                after_value = false;
            } else if t.is_lead() {
                let rest = &part[i + 1..];
                let skipped = rest
                    .iter()
                    .take_while(|t| t.is_lead() || t.is_symbol())
                    .count();
                if !rest.get(skipped).is_some_and(ValueToken::is_value) {
                    return rest.len() == 1 && OBJECT_PREPOSITIONS.contains(&t.word.as_str());
                }
                after_value = false;
                i += skipped;
            } else {
                return false;
            }
            i += 1;
        }
        part.iter().any(ValueToken::is_value)
    }
}

/// Whether `word` alone is a verb [`is_finite_verb`] knows.
fn reads_as_verb(word: &str) -> bool {
    is_finite_verb(&[word.to_string()], 0, false)
}

/// Whether the text inside a pair of brackets is only values: `(2.1, 3.4)`,
/// `(1.4 m/s or 1.9 m/s)`, or a value and one word (`(168 hours)`).
fn brackets_hold_values(inside: &str) -> bool {
    let tokens = value_tokens(inside);
    match tokens.as_slice() {
        [value, word] if value.is_value() && !reads_as_verb(&word.word) => true,
        tokens => tokens.iter().all(|t| {
            t.is_value()
                || t.is_symbol()
                || t.is_unit()
                || t.is_lead()
                || matches!(t.word.as_str(), "and" | "or")
        }),
    }
}

fn value_tokens(text: &str) -> Vec<ValueToken> {
    text.split_whitespace()
        .map(|raw| ValueToken {
            word: if raw == "&" {
                raw.to_string()
            } else {
                raw.trim_matches(|c: char| !c.is_alphanumeric())
                    .to_lowercase()
            },
            raw: raw.trim_matches(|c: char| !c.is_alphanumeric()).to_string(),
        })
        .collect()
}

/// Whether every number of `sentence` stands under one predicate: nothing in
/// it joins a second clause, or what stands after each joiner is one more value
/// of a list ([`ValuesSoFar::continued_by`]).
///
/// It asks for the form of a value list instead of looking for a second verb,
/// because no closed list knows every verb (`lead melts at 327 C`, `mice weigh
/// 25 g`), and a compound claim missed here is lost to every reader of the
/// screen. A list in another form (`… and the gull model 0.64`) is counted as
/// several assertions: the cheaper error.
fn has_one_predicate_for_its_numbers(sentence: &str) -> bool {
    // Brackets that hold only values say nothing new; others may hold a clause.
    let mut flat = String::with_capacity(sentence.len());
    let mut rest = sentence;
    while let Some(open) = rest.find(['(', '[']) {
        flat.push_str(&rest[..open]);
        let inside = &rest[open + 1..];
        let Some(close) = inside.find([')', ']']) else {
            return false;
        };
        if !brackets_hold_values(&inside[..close]) {
            return false;
        }
        // A list may be made of brackets (`were (1-2), (3-4) and (5-6)`).
        flat.push_str(" 0 ");
        rest = &inside[close + 1..];
    }
    flat.push_str(rest);

    // Cut at joiners, and at punctuation that can stand between two clauses.
    let mut parts: Vec<Vec<ValueToken>> = vec![Vec::new()];
    let mut introduced = false;
    let mut tokens = value_tokens(&flat).into_iter().peekable();
    let mut ends = flat.split_whitespace();
    while let Some(token) = tokens.next() {
        let written = ends.next().unwrap_or_default();
        let before_value = tokens.peek().is_some_and(ValueToken::is_value);
        let joins = match token.word.as_str() {
            "after" | "before" | "since" | "until" | "as" => !before_value,
            word => JOINERS.contains(&word),
        };
        // A dash glued to a word (`bar \u{2013}the seal`, `bar\u{2014}the seal`).
        if !token.is_symbol()
            && (written.contains('\u{2014}')
                || (!token.is_value() && written.trim_matches('\u{2013}') != written))
        {
            return false;
        }
        let dash = matches!(written, "-" | "--" | "\u{2013}" | "\u{2014}") && !before_value;
        if joins || dash {
            parts.push(Vec::new());
            continue;
        }
        if let Some(part) = parts.last_mut() {
            part.push(token);
        }
        if written.ends_with([',', ';', ':']) {
            // `On the harbour set, …`: the clause is still to come.
            let introduction = parts.len() == 1
                && !introduced
                && written.ends_with(',')
                && INTRODUCTIONS.contains(&parts[0][0].word.as_str());
            introduced = true;
            if !introduction {
                parts.push(Vec::new());
            }
        }
    }
    // A joiner that opens the sentence (`While X rose, Y fell`) leaves the
    // first part empty, and the next one then has to be a value. A part without
    // a letter or digit (the `…` of `1, 2, 3, …`) says nothing.
    let mut so_far = ValuesSoFar::default();
    parts.iter().enumerate().all(|(n, part)| {
        let one = n == 0 || part.iter().all(ValueToken::is_symbol) || so_far.continued_by(part);
        so_far.read(part);
        one
    })
}

/// Longest heading, in words, that [`is_title`] takes for a title.
const TITLE_MAX_WORDS: usize = 8;

/// Whether the text of a heading line only names what follows it (`SETUP`,
/// `Materials and methods`). Anything that may assert something is not a
/// title: a lower-case start (`# of failures rose`), a closing `.`, `!` or `?`,
/// a sentence boundary, a clause join, a colon with text after it, a quantity,
/// a known finite verb, or more than [`TITLE_MAX_WORDS`] words.
fn is_title(heading: &str) -> bool {
    let words = tokenize(heading);
    words.len() <= TITLE_MAX_WORDS
        && !heading.starts_with(char::is_lowercase)
        && !heading.ends_with(['.', '!', '?'])
        && !heading.trim_end_matches(':').contains(':')
        && sentence_count(heading) <= 1
        && clause_join_count(heading) == 0
        && quantity_count(heading) == 0
        && !(0..words.len()).any(|i| is_finite_verb(&words, i, true))
}

/// `text` without what only names a place in a document: a leading
/// `⟦document/section⟧` breadcrumb, and each Markdown heading line (one to six
/// `#` and a space) that [`is_title`]. Any other heading line keeps its text
/// and loses only the `#` marks.
fn without_headings(text: &str) -> String {
    let mut body = text.trim();
    if let Some((_, rest)) = body
        .strip_prefix('⟦')
        .and_then(|inner| inner.split_once('⟧'))
    {
        body = rest;
    }
    body.lines()
        .filter_map(|line| {
            let unmarked = line.trim_start().trim_start_matches('#');
            let marks = line.trim_start().len() - unmarked.len();
            if !(1..=6).contains(&marks) || !unmarked.starts_with(char::is_whitespace) {
                return Some(line);
            }
            let heading = unmarked.trim();
            (!is_title(heading)).then_some(heading)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Estimate how many logically independent assertions `text` makes.
///
/// A heuristic with no parser and no database, so the MCP server and the CLI
/// share it. Title-like headings are dropped first (a text that is only a title
/// makes no assertion and counts 0). Three signals, each documented on
/// [`ConjunctScreen`]:
///
/// * sentences ([`sentence_count`]'s boundaries, but not right after a common
///   abbreviation or a middle initial);
/// * clause joins inside a sentence;
/// * distinct numeric quantities, halved and rounded up, unless each sentence
///   has one predicate for all its numbers: nothing joins a second clause, or
///   only more values follow ([`VALUE_LIST_IS_ONE_ASSERTION`]).
///
/// Its errors run in both directions. They are accepted because its one
/// refusal is opt-in, off by default, and narrow (see the module doc): under
/// `EPIGRAPH_CONTRADICT_COMPOUND_GUARD=refuse` a false positive blocks only a
/// `contradicts` or `refutes` edge onto a target with no `decomposes_to`
/// children, and decomposing that target first clears it. A noun-phrase `and`
/// ("apples and pears are fruit") is not counted, so "X rose and Y fell"
/// without a comma (and with fewer than three quantities) is missed; a comma
/// list opened by an introductory phrase ("In May, X rose, and Y fell") reads
/// as a list and its join is missed; unlike quantities under one predicate
/// ("the sample held 12 mg iron at 7.4 pH for 3 days") are missed; a
/// non-restrictive `, which` that only describes ("the lab, which is in Oslo")
/// is counted.
pub fn conjunct_screen(text: &str) -> ConjunctScreen {
    let text = without_headings(text);
    let sentences = count_sentences(&text, true);
    let clause_joins = clause_join_count(&text);
    let quantities = quantity_count(&text);
    ConjunctScreen {
        sentences,
        clause_joins,
        quantities,
        conjunct_count: (sentences + clause_joins).max(quantity_assertions(&text, quantities)),
    }
}

/// [`ConjunctScreen::clause_joins`] of `text`.
fn clause_join_count(text: &str) -> usize {
    let chars: Vec<char> = text.trim().chars().collect();
    // The word starting at `i` (letters only, lower-cased) and where it ends.
    let word_at = |i: usize| -> (String, usize) {
        let mut j = i;
        while j < chars.len() && chars[j].is_alphabetic() {
            j += 1;
        }
        (chars[i..j].iter().collect::<String>().to_lowercase(), j)
    };
    let last_word_char = chars.iter().rposition(|c| c.is_alphanumeric());
    let mut joins = 0;
    // Commas since the last sentence or clause boundary: a `, and` after one
    // closes a list rather than joining a clause.
    let mut commas = 0usize;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            // The point of a decimal ends nothing: `4, 7.5, and 9` is a list.
            // A digit only after it is a citation mark (`slowly.3 The`).
            '.' if i > 0
                && chars[i - 1].is_ascii_digit()
                && chars.get(i + 1).is_some_and(char::is_ascii_digit) => {}
            '.' | '!' | '?' | '\n' => commas = 0,
            ';' => {
                // A semicolon with more text after it joins two clauses.
                if last_word_char.is_some_and(|last| last > i) {
                    joins += 1;
                }
                commas = 0;
            }
            ',' if chars.get(i + 1).is_some_and(|c| c.is_whitespace()) => {
                let mut k = i + 1;
                while k < chars.len() && chars[k].is_whitespace() {
                    k += 1;
                }
                let (word, end) = word_at(k);
                let followed = chars.get(end).is_some_and(|c| c.is_whitespace());
                if followed && CLAUSE_CONNECTORS.contains(&word.as_str()) {
                    if word == "and" && commas > 0 {
                        // `A, B, and C`: a list tail.
                    } else {
                        joins += 1;
                        commas = 0;
                    }
                    i = end;
                    continue;
                }
                commas += 1;
            }
            _ if c.is_alphabetic() && (i == 0 || !chars[i - 1].is_alphanumeric()) => {
                let (word, end) = word_at(i);
                // `whereas` joins two clauses with or without a comma; the
                // comma form was counted (and skipped past) above.
                if word == "whereas" {
                    joins += 1;
                    commas = 0;
                }
                i = end;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    joins
}

/// Words whose following number is a label, not a quantity (`Fig. 3`,
/// `Eq. (4)`, `Table 2`), lower-cased and without a trailing dot.
const REFERENCE_WORDS: [&str; 22] = [
    "fig",
    "figs",
    "figure",
    "figures",
    "eq",
    "eqs",
    "eqn",
    "eqns",
    "equation",
    "equations",
    "ref",
    "refs",
    "reference",
    "sec",
    "secs",
    "section",
    "sections",
    "tab",
    "table",
    "tables",
    "ch",
    "chapter",
];

/// The [`REFERENCE_WORDS`] that are also units or words (`10 sec`, `ch`,
/// `tab`): a label only when capitalised or dotted, and not after a number.
const SHORT_REFERENCE_WORDS: [&str; 4] = ["sec", "secs", "tab", "ch"];

/// A dash or minus as written in ranges and notation: `-`, `–`, `—`, `−`.
fn is_dash(c: char) -> bool {
    matches!(c, '-' | '\u{2013}' | '\u{2014}' | '\u{2212}')
}

/// Whether the digit at `chars[i]` is the label of a [`REFERENCE_WORDS`]
/// word: the word, an optional `.`, spaces and an optional `(` before it.
fn is_reference_label(chars: &[char], i: usize) -> bool {
    let mut k = i;
    if k > 0 && chars[k - 1] == '(' {
        k -= 1;
    }
    while k > 0 && chars[k - 1] == ' ' {
        k -= 1;
    }
    let dotted = k > 0 && chars[k - 1] == '.';
    if dotted {
        k -= 1;
    }
    let end = k;
    while k > 0 && chars[k - 1].is_alphabetic() {
        k -= 1;
    }
    // The number must be separated from the word: `Fig3` is glued, not a
    // label, and is handled by the glued rule.
    if k == end || end == i {
        return false;
    }
    let word: String = chars[k..end].iter().collect::<String>().to_lowercase();
    if !REFERENCE_WORDS.contains(&word.as_str()) {
        return false;
    }
    if !SHORT_REFERENCE_WORDS.contains(&word.as_str()) {
        return true;
    }
    // A short form is a label only when written as one (`Sec. 4`, `sec. 4`,
    // `Tab 2`), and never as the unit of a number before it (`10 sec 5`).
    let mut b = k;
    while b > 0 && chars[b - 1] == ' ' {
        b -= 1;
    }
    let after_number = b < k && b > 0 && chars[b - 1].is_ascii_digit();
    (dotted || chars[k].is_uppercase()) && !after_number
}

/// Whether the digit at `chars[i]` is an exponent: right after `^`, with an
/// optional sign and opening brace between (`10^4`, `cm^-1`, `10^{-9}`).
fn is_exponent(chars: &[char], i: usize) -> bool {
    let mut k = i;
    for _ in 0..2 {
        if k > 0 && (is_dash(chars[k - 1]) || matches!(chars[k - 1], '+' | '{' | '(')) {
            k -= 1;
        }
    }
    k > 0 && chars[k - 1] == '^'
}

/// The end (one past the closer) of bracketed notation whose first digit is
/// `chars[i]`, if it is notation rather than a quantity.
///
/// The group holds only digits, spaces, commas, dashes, `×`/`x`, `√` and
/// combining overbars. Square, curly and angle brackets always make notation
/// (Miller directions and families, citations); a parenthesis does when it is
/// glued to a letter (`Si(100)`, `Si(1-10)`, `c(4×2)`), is one run of three or
/// more digits (`(111)`, `(0001)`) or holds a product, a root or an overbar.
/// A free-standing parenthesis with a space, comma or dash inside is a range
/// or a list (`(10-20)`, `(3, 4)`), so its numbers stay quantities.
fn bracketed_notation_end(chars: &[char], i: usize) -> Option<usize> {
    let open = *chars.get(i.checked_sub(1)?)?;
    let close = match open {
        '(' => ')',
        '[' => ']',
        '{' => '}',
        '<' => '>',
        _ => return None,
    };
    let mut k = i;
    let (mut digits, mut product, mut separated) = (0, false, false);
    while k < chars.len() {
        let c = chars[k];
        if c.is_ascii_digit() {
            digits += 1;
        } else if matches!(c, '\u{d7}' | 'x' | '\u{221a}' | '\u{304}' | '\u{305}') {
            product = true;
        } else if c == ' ' || c == ',' || is_dash(c) {
            separated = true;
        } else {
            break;
        }
        k += 1;
    }
    if chars.get(k) != Some(&close) {
        return None;
    }
    let glued = i >= 2 && chars[i - 2].is_alphabetic();
    let index = digits >= 3 && !separated;
    let notation = open != '(' || glued || index || product;
    notation.then_some(k + 1)
}

/// From `chars[j]`, just past a number, the first digit of the number a join
/// continues into, if one does: `×` or `x` (a product, or the `× 10` of
/// scientific notation), or `±`, `+/-`, `+-` (an uncertainty), each with
/// optional spaces around it. `x` must stand alone: `3 xenon` joins nothing.
fn joined_number_start(chars: &[char], j: usize) -> Option<usize> {
    let skip_spaces = |mut k: usize| {
        while k < chars.len() && chars[k] == ' ' {
            k += 1;
        }
        k
    };
    let k = skip_spaces(j);
    let after_op = match chars.get(k)? {
        '\u{d7}' | '\u{b1}' => k + 1,
        'x' if !chars.get(k + 1).is_some_and(|c| c.is_alphabetic()) => k + 1,
        '+' if chars.get(k + 1) == Some(&'/') && chars.get(k + 2).is_some_and(|&c| is_dash(c)) => {
            k + 3
        }
        '+' if chars.get(k + 1).is_some_and(|&c| is_dash(c)) => k + 2,
        _ => return None,
    };
    let mut n = skip_spaces(after_op);
    if chars.get(n) == Some(&'\u{221a}') {
        n += 1;
    }
    chars.get(n)?.is_ascii_digit().then_some(n)
}

/// [`ConjunctScreen::quantities`] of `text`.
fn quantity_count(text: &str) -> usize {
    let chars: Vec<char> = text.chars().collect();
    let mut seen = std::collections::BTreeSet::new();
    let mut i = 0;
    while i < chars.len() {
        if !chars[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        if let Some(end) = bracketed_notation_end(&chars, i) {
            i = end;
            continue;
        }
        // Glued to a word on the left (`CO2`, `Q3`, `v1.2`, `COVID-19`), or by
        // a dash to bracketed notation (the `2×1` of `Si(100)−2×1`); an
        // exponent; or a figure/equation/reference label.
        let glued = (i > 0
            && (chars[i - 1].is_alphabetic()
                || chars[i - 1] == '_'
                || (is_dash(chars[i - 1])
                    && i > 1
                    && (chars[i - 2].is_alphabetic() || chars[i - 2] == ')'))))
            || is_exponent(&chars, i)
            || is_reference_label(&chars, i);
        let start = i;
        let mut j = i;
        loop {
            while j < chars.len() && chars[j].is_ascii_digit() {
                j += 1;
            }
            // A decimal point or thousands separator inside the number.
            if j + 1 < chars.len() && matches!(chars[j], '.' | ',') && chars[j + 1].is_ascii_digit()
            {
                j += 1;
                continue;
            }
            // A dash range (`3-5`, `3–5`, `3−5`) is one quantity.
            if j + 1 < chars.len() && is_dash(chars[j]) && chars[j + 1].is_ascii_digit() {
                j += 1;
                continue;
            }
            // An exponent belongs to its number: `10^4`, `10^-9`, `10^{23}`.
            if chars.get(j) == Some(&'^') {
                let mut k = j + 1;
                while k < chars.len() && (matches!(chars[k], '{' | '(' | '+') || is_dash(chars[k]))
                {
                    k += 1;
                }
                if chars.get(k).is_some_and(|c| c.is_ascii_digit()) {
                    while k < chars.len() && chars[k].is_ascii_digit() {
                        k += 1;
                    }
                    if matches!(chars.get(k), Some('}' | ')')) {
                        k += 1;
                    }
                    j = k;
                    continue;
                }
            }
            // A product, scientific notation or an uncertainty is one.
            if let Some(next) = joined_number_start(&chars, j) {
                j = next;
                continue;
            }
            break;
        }
        // Spaces inside a joined quantity (`78 ± 14`) are not part of its
        // identity: `78±14` and `78 ± 14` are the same quantity.
        let literal: String = chars[start..j].iter().filter(|c| **c != ' ').collect();
        i = j;
        if glued {
            continue;
        }
        let year = literal.len() == 4
            && literal
                .parse::<u32>()
                .is_ok_and(|y| (1800..=2199).contains(&y));
        if !year {
            seen.insert(literal);
        }
    }
    seen.len()
}

// =============================================================================
// CONJUNCT ESTIMATE: how many independent assertions does a claim carry?
// =============================================================================

/// Signal name: the text has more than one sentence ([`sentence_count`]'s
/// boundaries).
pub const SIGNAL_SENTENCES: &str = "sentences";
/// Signal name: a sentence has `;` outside parentheses.
pub const SIGNAL_SEMICOLON: &str = "semicolon";
/// Signal name: `and` / `but` / `whereas` / `while` joins two parts that each
/// have a finite verb.
pub const SIGNAL_COORDINATION: &str = "coordination";
/// Signal name: an inline enumeration, `(1) … (2) …`, `1) … 2) …`,
/// `(a) … (b) …` or `(i) … (ii) …`.
pub const SIGNAL_ENUMERATION: &str = "enumeration";
/// Signal name: `respectively`, which binds several values to several
/// referents in one clause.
pub const SIGNAL_RESPECTIVELY: &str = "respectively";

/// An estimated count of at least this many makes a claim compound-suspect.
pub const COMPOUND_SUSPECT_MIN_CONJUNCTS: usize = 2;

/// What [`conjunct_estimate`] found in one claim.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConjunctEstimate {
    /// Estimated number of independently assertable statements. 0 for blank
    /// text, otherwise at least 1.
    pub count: usize,
    /// The rules that raised `count` above 1, each at most once, in the fixed
    /// order sentences, semicolon, coordination, enumeration, respectively.
    /// Empty when `count <= 1`.
    pub signals: Vec<&'static str>,
}

impl ConjunctEstimate {
    /// Whether the claim probably asserts several independent conjuncts
    /// (`count >= COMPOUND_SUSPECT_MIN_CONJUNCTS`).
    pub fn compound_suspect(&self) -> bool {
        self.count >= COMPOUND_SUSPECT_MIN_CONJUNCTS
    }
}

/// Estimate how many independent assertions `text` makes (backlog `72850d43`).
///
/// A COUNT with the rules that produced it, not a verdict: narrative protocol
/// and postmortem claims are legitimately long, so nothing should reject on
/// it. It is advisory and separate from [`looks_atomic`], which stays the one
/// rule `decompose_claims` skips on. The two can disagree: a short single
/// sentence such as `"The test passed and the build failed."` is
/// `looks_atomic` (terminal by the 2026-10-14 ruling) and has an estimate
/// of 2.
///
/// DIAGNOSTIC since backlog `74580d03`: no surface reports this count. The
/// canonical count is [`conjunct_screen`]'s, and only this function's
/// [`ConjunctEstimate::signals`] are served (as `query_undecomposed_claims`'
/// `conjunct_signals`).
///
/// Deterministic, no model, no lexicon beyond the closed word lists in this
/// file. Per sentence (the boundaries are [`sentence_count`]'s) the estimate
/// is the largest of:
///
/// * the clauses: the sentence is cut at every `;` outside parentheses, and
///   each piece counts once, or once per part when `and` / `but` / `whereas` /
///   `while` separates parts that EACH hold a finite verb and at least two
///   words (`"A binds B and C"` is one; `"A binds B and inhibits C"` is two);
/// * the items of an inline enumeration (`(1) … (2) … (3) …`);
/// * 2, when the sentence says `respectively`.
///
/// The sentence estimates are summed.
///
/// Unlike [`sentence_count`], the coordination rule errs toward NOT counting:
/// finite verbs are recognised from a closed list plus `-ed` forms (not after
/// a determiner or preposition, not before a participial preposition), so
/// `"Yields rose and costs fell"` counts 2 but a sentence whose verbs are
/// outside the list counts 1. A hit is meant to be labelled and sent for
/// re-decomposition, and a wrong label on an atomic claim is noise on every
/// later read, so precision is preferred. Known false positives: parenthesised
/// citation numbers `(1) … (2)` read as an enumeration, and a participle used
/// as an adjective right after a conjunction (`"The kit contains buffer and
/// prepared slides."` counts 2).
/// Several numeric quantities bound to different referents are NOT detected
/// except through `;` and `respectively`.
pub fn conjunct_estimate(text: &str) -> ConjunctEstimate {
    let sentences = split_sentences(text);
    if sentences.is_empty() {
        return ConjunctEstimate::default();
    }
    let mut count = 0;
    let (mut semicolon, mut coordination, mut enumeration, mut respectively) =
        (false, false, false, false);
    for sentence in &sentences {
        let flat = strip_parenthesised(sentence);
        let mut clauses = 0;
        let mut pieces = 0;
        for piece in flat.split(';') {
            let tokens = tokenize(piece);
            if tokens.is_empty() {
                continue;
            }
            pieces += 1;
            let parts = coordinated_clauses(&tokens);
            if parts > 1 {
                coordination = true;
            }
            clauses += parts;
        }
        if pieces > 1 {
            semicolon = true;
        }
        let mut best = clauses.max(1);
        let items = inline_enumeration_items(sentence);
        if items > best {
            best = items;
            enumeration = true;
        }
        if best < 2 && tokenize(&flat).iter().any(|t| t == "respectively") {
            best = 2;
            respectively = true;
        }
        count += best;
    }
    let mut signals = Vec::new();
    if count > 1 {
        for (on, name) in [
            (sentences.len() > 1, SIGNAL_SENTENCES),
            (semicolon, SIGNAL_SEMICOLON),
            (coordination, SIGNAL_COORDINATION),
            (enumeration, SIGNAL_ENUMERATION),
            (respectively, SIGNAL_RESPECTIVELY),
        ] {
            if on {
                signals.push(name);
            }
        }
    }
    ConjunctEstimate { count, signals }
}

/// `text` cut at [`sentence_count`]'s boundaries.
fn split_sentences(text: &str) -> Vec<String> {
    cut_sentences(text, false)
}

/// `text` without anything inside `(…)` or `[…]`, so `(p < 0.05; n = 12)` and
/// `(mean and SD)` cut nothing. An unmatched closer is dropped.
fn strip_parenthesised(text: &str) -> String {
    let mut depth = 0usize;
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

/// Lower-cased whitespace-separated words, with punctuation trimmed from both
/// ends (an inner apostrophe or hyphen stays). Words that were only
/// punctuation are dropped.
fn tokenize(text: &str) -> Vec<String> {
    text.split_whitespace()
        .map(|w| {
            w.trim_matches(|c: char| !c.is_alphanumeric())
                .to_lowercase()
        })
        .filter(|w| !w.is_empty())
        .collect()
}

/// The conjunctions the coordination rule cuts at. `or` is absent: a
/// disjunction asserts neither side.
const COORDINATORS: [&str; 4] = ["and", "but", "whereas", "while"];

/// Auxiliaries, copulas and modals.
const AUXILIARIES: [&str; 33] = [
    "is", "are", "was", "were", "has", "have", "had", "does", "do", "did", "can", "could", "will",
    "would", "shall", "should", "may", "might", "must", "cannot", "isn't", "aren't", "wasn't",
    "weren't", "hasn't", "haven't", "hadn't", "doesn't", "don't", "didn't", "can't", "won't",
    "couldn't",
];

/// Frequent finite verbs of the corpus that the `-ed` rule cannot see: third
/// person singular presents and irregular pasts.
const FINITE_VERBS: [&str; 64] = [
    "increases",
    "decreases",
    "shows",
    "binds",
    "causes",
    "reduces",
    "requires",
    "uses",
    "returns",
    "fails",
    "passes",
    "holds",
    "gives",
    "takes",
    "makes",
    "yields",
    "produces",
    "contains",
    "remains",
    "becomes",
    "became",
    "exists",
    "needs",
    "runs",
    "ran",
    "writes",
    "wrote",
    "reads",
    "rose",
    "fell",
    "grew",
    "found",
    "led",
    "leads",
    "means",
    "works",
    "breaks",
    "broke",
    "keeps",
    "kept",
    "went",
    "goes",
    "gets",
    "got",
    "depends",
    "supports",
    "contradicts",
    "refutes",
    "implies",
    "predicts",
    "matches",
    "differs",
    "exceeds",
    "drops",
    "rises",
    "falls",
    "appears",
    "occurs",
    "lacks",
    "allows",
    "prevents",
    "enables",
    "skips",
    "stores",
];

/// Words after which an `-ed` form is a modifier, not a finite verb
/// (`the filtered rows`, `of retired edges`).
const MODIFIER_LEADS: [&str; 20] = [
    "the", "a", "an", "this", "that", "these", "those", "its", "their", "each", "every", "any",
    "no", "of", "in", "by", "with", "for", "to", "from",
];

/// Prepositions that, right after an `-ed` form, mark it as a participial
/// modifier (`the arm, measured under two buffers, turns`). `by` and `to` are
/// left out: `increased by 20%` and `dropped to zero` are finite far more
/// often than not.
const PARTICIPLE_TAILS: [&str; 17] = [
    "under", "from", "on", "in", "with", "at", "for", "as", "during", "using", "via", "across",
    "over", "through", "into", "within", "against",
];

/// `-ed` words that are not past forms.
const NOT_PAST_FORMS: [&str; 5] = ["embed", "hundred", "sacred", "naked", "wicked"];

/// Whether `tokens[i]` reads as a finite verb. `first_part` is true for the
/// part before the first coordinator, which must carry its own subject: there
/// an `-ed` form in first position is a modifier (`Retired edges …`), while a
/// later part may open with one (`… and decreased C`, subject shared).
fn is_finite_verb(tokens: &[String], i: usize, first_part: bool) -> bool {
    let t = tokens[i].as_str();
    if AUXILIARIES.contains(&t) || FINITE_VERBS.contains(&t) {
        return true;
    }
    if t.len() < 4 || !t.ends_with("ed") || t.ends_with("eed") || NOT_PAST_FORMS.contains(&t) {
        return false;
    }
    if tokens
        .get(i + 1)
        .is_some_and(|next| PARTICIPLE_TAILS.contains(&next.as_str()))
    {
        return false;
    }
    if i == 0 {
        return !first_part;
    }
    !MODIFIER_LEADS.contains(&tokens[i - 1].as_str())
}

/// Number of coordinated clauses in one `;`-free piece: its parts between
/// coordinators that hold a finite verb and at least two words, and never
/// less than 1. A coordinator between two numbers (`between 3 and 5`) does not
/// cut.
fn coordinated_clauses(tokens: &[String]) -> usize {
    let starts_with_digit = |t: &String| t.chars().next().is_some_and(|c| c.is_ascii_digit());
    let mut clauses = 0;
    let mut part: Vec<String> = Vec::new();
    let mut first_part = true;
    let mut close = |part: &mut Vec<String>, first_part: &mut bool| {
        if part.len() >= 2 && (0..part.len()).any(|i| is_finite_verb(part, i, *first_part)) {
            clauses += 1;
        }
        part.clear();
        *first_part = false;
    };
    for (i, t) in tokens.iter().enumerate() {
        let numeric_range = i > 0
            && i + 1 < tokens.len()
            && starts_with_digit(&tokens[i - 1])
            && starts_with_digit(&tokens[i + 1]);
        if COORDINATORS.contains(&t.as_str()) && !numeric_range {
            close(&mut part, &mut first_part);
        } else {
            part.push(t.clone());
        }
    }
    close(&mut part, &mut first_part);
    clauses.max(1)
}

/// Items of an inline enumeration in `sentence`: the longest of the runs
/// `(1) (2) …` / `1) 2) …`, `(a) (b) …` and `(i) (ii) …` that starts at its
/// first label and keeps order. 0 when no run reaches two items.
fn inline_enumeration_items(sentence: &str) -> usize {
    const ROMAN: [&str; 8] = ["i", "ii", "iii", "iv", "v", "vi", "vii", "viii"];
    let (mut number, mut letter, mut roman) = (0usize, 0u8, 0usize);
    for word in sentence.split_whitespace() {
        let word = word.trim_end_matches([',', ';', ':', '.']);
        let Some(body) = word.strip_suffix(')') else {
            continue;
        };
        let (label, parenthesised) = match body.strip_prefix('(') {
            Some(inner) => (inner, true),
            None => (body, false),
        };
        if label.is_empty() || label.len() > 4 {
            continue;
        }
        if label.chars().all(|c| c.is_ascii_digit()) {
            if label.parse::<usize>().ok() == Some(number + 1) {
                number += 1;
            }
            continue;
        }
        // A bare `a)` is too often the tail of a parenthetical; letters and
        // roman numerals need both brackets.
        if !parenthesised {
            continue;
        }
        if roman < ROMAN.len() && label == ROMAN[roman] {
            roman += 1;
        }
        if label.len() == 1 && label.as_bytes()[0] == b'a' + letter && letter < 26 {
            letter += 1;
        }
    }
    let items = number.max(letter as usize).max(roman);
    if items >= 2 {
        items
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_short_sentence_looks_atomic() {
        assert_eq!(sentence_count("Water boils at 100 C at sea level."), 1);
        assert!(looks_atomic("Water boils at 100 C at sea level."));
        // No terminal punctuation at all is still one sentence.
        assert!(looks_atomic("Gravity bends light"));
    }

    #[test]
    fn two_sentences_are_not_atomic_even_when_short() {
        let t = "Gravity bends light. Time dilates near mass.";
        assert_eq!(sentence_count(t), 2);
        assert!(
            !looks_atomic(t),
            "two sentences are compound regardless of length"
        );
        assert_eq!(sentence_count("Is it true? Yes! It is."), 3);
    }

    #[test]
    fn one_long_sentence_is_not_atomic() {
        let long = format!("The system {} works.", "really ".repeat(30));
        assert_eq!(sentence_count(&long), 1);
        assert!(long.chars().count() > ATOMIC_MAX_CHARS);
        assert!(
            !looks_atomic(&long),
            "over the char cap is compound-suspect"
        );
    }

    #[test]
    fn the_char_cap_is_inclusive_and_counts_chars_not_bytes() {
        let exact = "a".repeat(ATOMIC_MAX_CHARS);
        assert!(looks_atomic(&exact), "exactly the cap is still atomic");
        let over = "a".repeat(ATOMIC_MAX_CHARS + 1);
        assert!(!looks_atomic(&over));
        // 160 two-byte chars: 320 bytes, 160 chars -> atomic.
        let multibyte = "é".repeat(ATOMIC_MAX_CHARS);
        assert!(multibyte.len() > ATOMIC_MAX_CHARS);
        assert!(looks_atomic(&multibyte), "cap is in chars, not bytes");
    }

    #[test]
    fn decimals_and_dotted_names_are_not_boundaries() {
        assert_eq!(sentence_count("Version 3.5 of epigraph.io ships in Q3."), 1);
        assert_eq!(sentence_count("pH was 7.4 in the sample"), 1);
    }

    #[test]
    fn lowercase_after_a_period_is_not_a_boundary() {
        // Conservative in the other direction would be wrong here: "etc. and"
        // continues the sentence.
        assert_eq!(sentence_count("apples, pears, etc. are fruit"), 1);
    }

    #[test]
    fn line_breaks_between_non_blank_lines_are_boundaries() {
        assert_eq!(sentence_count("- first point\n- second point"), 2);
        assert_eq!(sentence_count("First line.\nSecond line."), 2);
        // A trailing newline adds nothing.
        assert_eq!(sentence_count("Only line.\n\n"), 1);
    }

    #[test]
    fn empty_text_has_no_sentences() {
        assert_eq!(sentence_count(""), 0);
        assert_eq!(sentence_count("   "), 0);
    }

    // --- conjunct screen ---

    fn screen(t: &str) -> ConjunctScreen {
        conjunct_screen(t)
    }

    #[test]
    fn a_single_assertion_screens_atomic() {
        let s = screen("Water boils at 100 C at sea level.");
        assert_eq!(
            s,
            ConjunctScreen {
                sentences: 1,
                clause_joins: 0,
                quantities: 1,
                conjunct_count: 1
            }
        );
        assert!(!s.is_compound());
    }

    #[test]
    fn a_noun_phrase_and_is_not_a_conjunct() {
        let s = screen("Apples and pears are fruit.");
        assert_eq!(s.clause_joins, 0);
        assert_eq!(s.conjunct_count, 1);
        assert!(!s.is_compound());
    }

    #[test]
    fn a_comma_list_tail_is_not_a_join() {
        let s = screen("Apples, pears, and plums are fruit.");
        assert_eq!(s.clause_joins, 0, "{s:?}");
        assert!(!s.is_compound());
        // A decimal inside the list does not end it.
        let s = screen("Weights were 4 g, 7.5 g, and 9 g.");
        assert_eq!(s.clause_joins, 0, "{s:?}");
        // A citation mark after a full stop is no decimal.
        let s = screen("The plums ripened, slowly.3 The frost came, and the figs died.");
        assert_eq!(s.clause_joins, 1, "{s:?}");
        // A boundary between a list and a join still does.
        let s = screen("Apples, pears and plums ripened. The frost came, and the figs died.");
        assert_eq!(s.clause_joins, 1, "{s:?}");
    }

    #[test]
    fn one_sentence_joining_two_clauses_screens_compound() {
        // `looks_atomic` accepts this: one sentence, under the char cap. The
        // screen is what catches it.
        let t = "The catalyst raised the yield, but it shortened the column life.";
        assert!(looks_atomic(t));
        let s = screen(t);
        assert_eq!(s.sentences, 1);
        assert_eq!(s.clause_joins, 1);
        assert_eq!(s.conjunct_count, 2);
        assert!(s.is_compound());
        let semi = screen("The pump failed; the backup took over within seconds.");
        assert_eq!(semi.clause_joins, 1);
        assert!(semi.is_compound());
        let whereas = screen("Group A improved whereas group B declined.");
        assert_eq!(whereas.clause_joins, 1);
        assert!(whereas.is_compound());
        let comma_whereas = screen("Group A improved, whereas group B declined.");
        assert_eq!(comma_whereas.clause_joins, 1, "counted once, not twice");
    }

    #[test]
    fn a_trailing_semicolon_joins_nothing() {
        assert_eq!(screen("The pump failed;").clause_joins, 0);
        assert_eq!(screen("The pump failed; ; .").clause_joins, 0);
        assert_eq!(
            screen("The pump failed; the fan ran; (idle);").clause_joins,
            2
        );
    }

    #[test]
    fn several_sentences_screen_compound() {
        let s = screen("Gravity bends light. Time dilates near mass.");
        assert_eq!(s.sentences, 2);
        assert_eq!(s.conjunct_count, 2);
        assert!(s.is_compound());
    }

    #[test]
    fn quantities_count_distinct_numbers_not_identifiers_or_years() {
        // A decimal is one quantity; Q3 and epigraph.io are not quantities.
        assert_eq!(
            screen("Version 3.5 of epigraph.io ships in Q3.").quantities,
            1
        );
        assert_eq!(
            screen("CO2 and H2O levels rose in COVID-19 wards").quantities,
            0
        );
        assert_eq!(
            screen("In 2020 the yield was 40%.").quantities,
            1,
            "a year is context"
        );
        assert_eq!(
            screen("Particles were 3-5 nm wide.").quantities,
            1,
            "a range is one"
        );
        assert_eq!(screen("Particles were 3\u{2013}5 nm wide.").quantities, 1);
        assert_eq!(screen("The run took 1,200 seconds.").quantities, 1);
        assert_eq!(
            screen("Both arms took 12 days and 12 days.").quantities,
            1,
            "distinct"
        );
    }

    #[test]
    fn quantities_count_only_across_coordinated_predicates() {
        let change = screen("Throughput rose from 40 to 55 requests per second.");
        assert_eq!(change.quantities, 2);
        assert_eq!(change.conjunct_count, 1);
        assert!(!change.is_compound(), "a change from one value to another");
        // Three numbers in a sentence that may hold two predicates count,
        // whether or not a list knows the verbs.
        for t in [
            "The new pump draws 12 W instead of 15 W and requires 3 L of coolant.",
            "The new pump hums at 12 Hz or 15 Hz and rapidly exceeds 40 degrees.",
            "Flow increased from 12 to 15 L and pressure decreased by 3 bar.",
            "The old oven used 9 kW or 11 kW and gave 40 loaves.",
            "The new oven draws 9 kW or 11 kW and bakes 40 loaves.",
        ] {
            let s = screen(t);
            assert_eq!((s.sentences, s.clause_joins), (1, 0), "{t:?}: {s:?}");
            assert_eq!(s.conjunct_count, 2, "{t:?}: {s:?}");
        }
    }

    #[test]
    fn a_counted_noun_may_repeat_in_a_value_list() {
        for t in [
            "Yields fell in 3 plots at 4 C and 5 plots at 9 C.",
            // `In` is capitalised, but `In 3` names nothing.
            "In 3 plots at 4 C and 5 plots at 9 C.",
        ] {
            let s = screen(t);
            assert!(s.quantities >= 3, "{t:?}: {s:?}");
            assert_eq!(s.conjunct_count, 1, "{t:?}: {s:?}");
        }
    }

    #[test]
    fn numbers_count_where_a_second_predicate_may_stand() {
        for t in [
            // A new subject, with verbs no list holds.
            "Copper melts at 1085 C and lead melts at 327 C under 1 atm.",
            "Copper melts at 1085 C, lead melts at 327 C, tin melts at 232 C.",
            "The Seller delivers 40 units within 10 days and the Buyer pays 900 USD.",
            "The beam deflects 4 mm under 20 kN and the column buckles at 35 kN.",
            "Rats weigh 300 g at 12 weeks and mice weigh 25 g.",
            "Neurons fire at 40 Hz in layer 2 and glia divide every 9 days.",
            "The dose hit 40 mg on day 3 and patients slept 9 h.",
            // The same subject.
            "The motor spins at 900 rpm drawing 12 A and stalls below 40 V.",
            "The motor spins at 900 rpm drawing 12 A and overheats after 20 min.",
            "The motor spins at 900 rpm on 12 A and then overheats after 20 min.",
            "The kiln burns 30 L of oil in 4 h and emits roughly 80 kg of soot.",
            "The bridge spans 120 m with 4 piers and it carries 900 cars per hour.",
            // A joiner that opens the sentence.
            "While flow rose from 3 to 5 L, pressure fell from 9 to 7 bar.",
            "Although flow rose from 3 to 5 L, pressure fell from 9 to 7 bar.",
            // An abbreviation in the first clause: one sentence for the count
            // and for this test.
            "Flow rose from 3 to 5 bar at approx. 300 K and pressure dropped to 2 bar.",
            // Commas alone, and joiners other than `and`.
            "Density is 2.3 g, porosity is 14%, hardness is 7.1.",
            "Heat flux hits 40 W at 9 mm yet stays below 20 W at 30 mm.",
            "Heat flux hits 40 W at 9 mm then sinks below 20 W at 30 mm.",
            "Ship speed peaks at 21 kn in 4 m swell & fuel burn climbs to 90 t.",
            "Flow fell from 5 to 3 L when pressure hit 9 bar.",
            "Flow fell from 5 to 3 L hence pressure hit 9 bar.",
            "Flow fell from 5 to 3 L thus pressure hit 9 bar.",
            "Flow fell from 5 to 3 L therefore pressure hit 9 bar.",
            "Flow fell from 5 to 3 L \u{2014} pressure hit 9 bar.",
            "Flow fell from 5 to 3 L\u{2014}pressure hit 9 bar.",
            "Flow fell from 5 to 3 L \u{2013}pressure hit 9 bar.",
            // A numbered name as the subject, twice with the same verb.
            "Pump 1 draws 5 kW at 3 bar and Pump 2 draws 9 kW.",
            "Valve 3 leaks at 4 bar after 2 h and Valve 7 leaks at 9 bar.",
            "Phase 2 costs 40 USD over 3 years and Phase 3 costs 90 USD.",
            // A verb behind a listed value.
            "Load rose from 3 kN on clay to 5 kN on sand and 7 kN on gravel cracks.",
            // A clause in brackets, a share as a subject, all capitals.
            "Flow fell from 5 to 3 L (pressure hit 9 bar).",
            "The drug helped 30% of men at 4 mg and 40% of women relapse.",
            "Of the mice 3 died at 4 C and 2 died at 9 C.",
            "COPPER MELTS AT 1085 C AND LEAD MELTS AT 327 C UNDER 1 ATM.",
        ] {
            let s = screen(t);
            assert_eq!((s.sentences, s.clause_joins), (1, 0), "{t:?}: {s:?}");
            assert!(s.conjunct_count >= 2, "{t:?}: {s:?}");
        }
    }

    /// POLICY CHOICE, open for the operator: unlike quantities under one
    /// predicate, with nothing joining them, count as ONE assertion. This is
    /// the only test that depends on it; `VALUE_LIST_IS_ONE_ASSERTION` decides.
    #[test]
    fn policy_unlike_quantities_under_one_predicate_are_one_assertion() {
        let s = screen("The sample held 12 mg iron with 3 mg zinc at 7.4 pH");
        assert_eq!(s.quantities, 3, "the component is still reported");
        assert_eq!(s.conjunct_count, 1);
    }

    /// Several numbers in one list of values, one interval or one formula. Each
    /// is one assertion (`VALUE_LIST_IS_ONE_ASSERTION`).
    const ONE_PREDICATE_MANY_NUMBERS: [&str; 8] = [
        "On the harbour set, TernNet scored F 0.81, GullNet F 0.64 and Heron Tagger F 0.39.",
        "Film thickness fell from 14 nm on fine to 11 nm on medium and 8 nm on coarse.",
        "Loaf height fell from 14 cm at 200 C to 11 cm at 220 C and 8 cm at 240 C.",
        "We estimate with 95% confidence that the true share is between 41.2% and 47.9%.",
        "The 90% confidence interval is (2.115, 3.402)",
        "The period of the pendulum is T = 6.283 / w_{1/3} for n = 1, 2, 3, \u{2026}",
        "The yield was 78 \u{b1} 14% at 300 K, 55 \u{b1} 9% at 350 K and 20 \u{b1} 4% at 400 K.",
        "Yields were (10-20), (30-40) and (50-60) percent.",
    ];

    #[test]
    fn numbers_under_one_predicate_are_one_assertion() {
        for t in ONE_PREDICATE_MANY_NUMBERS {
            let s = screen(t);
            assert!(
                s.quantities >= 3,
                "fixture must carry 3 numbers: {t:?}: {s:?}"
            );
            assert_eq!(s.conjunct_count, 1, "{t:?}: {s:?}");
        }
    }

    #[test]
    fn headings_and_breadcrumbs_assert_nothing() {
        // A heading alone makes no assertion.
        for t in [
            "## SETUP",
            "\u{27e6}bakery notes (3 parts; 2 authors)/SETUP\u{27e7}\n## SETUP\n\n",
        ] {
            assert_eq!(screen(t), ConjunctScreen::default(), "{t:?}");
        }
        // One sentence under a heading is one assertion.
        let one = "\u{27e6}bakery notes/PROOFING\u{27e7}\n### PROOFING\n\nDough rests overnight.";
        assert_eq!(screen(one).conjunct_count, 1);
        // What stands under the heading still counts in full.
        let two = format!("{one} Salt is added last.");
        assert_eq!(screen(&two).conjunct_count, 2);
        // A `#` that opens no heading, and brackets that open no breadcrumb,
        // are text.
        assert_eq!(screen("#4 failed. Then it passed.").sentences, 2);
        assert_eq!(
            screen("Dough rests \u{27e6}cold\u{27e7}. Salt is last.").sentences,
            2
        );
        assert_eq!(screen("\u{27e6}Dough rests. Salt is last.").sentences, 2);
    }

    #[test]
    fn a_heading_line_that_asserts_something_still_counts() {
        for (t, count) in [
            ("# Yield rose, but cost doubled. The plant closed.", 3),
            ("## Result: the valve fails at 90 C; the pump survives.", 2),
            ("# The licence ends in May. The deposit is forfeited.", 2),
            ("Intro line.\n# Finding: A failed. B passed.", 3),
            ("# Summary: rents climb\nThe plant closed.", 2),
            // `#` for "number" opens no heading.
            ("# of failures rose from 3 to 9, but throughput held.", 2),
            (
                "# of defects fell from 40 to 12 and # of returns rose from 3 to 9.",
                2,
            ),
        ] {
            let s = screen(t);
            assert_eq!(s.conjunct_count, count, "{t:?}: {s:?}");
        }
        // A title says nothing, with or without a coordinator in it.
        for t in [
            "# Materials and methods\nDough rests.",
            "## Results:\nDough rests.",
        ] {
            assert_eq!(screen(t).conjunct_count, 1, "{t:?}: {:?}", screen(t));
        }
    }

    #[test]
    fn a_middle_initial_does_not_end_a_sentence() {
        for t in [
            "The letter from Prof. Ada B. Clarke is from the late 1970s.",
            "The kiln was designed by Ada B. C. Dunne in Leeds.",
            "The kiln of Ada B. C. Dunne stands in Leeds.",
            "The panel heard Dr. Ada B. Clarke at noon.",
        ] {
            assert_eq!(screen(t).conjunct_count, 1, "{t:?}: {:?}", screen(t));
            assert!(sentence_count(t) > 1, "`looks_atomic`'s count is unchanged");
        }
        // Everything else that ends in one capital letter keeps its boundary.
        for t in [
            "The film melts at 300 K. Dewetting follows.",
            "The film melts in Kelvin at T. The rest holds.",
            "The trial enrolled Group B. Patients improved.",
            "The diet lacked Vitamin D. Deficiency followed.",
            "Compound B. Yields fell.",
            "The lead was Ada B. The kiln was cold.",
            "It was built by J. Clarke in Leeds.",
        ] {
            assert_eq!(screen(t).sentences, 2, "{t:?}");
        }
    }

    #[test]
    fn a_label_letter_ends_its_sentence() {
        for t in [
            "The trial used the Batch B. Yields fell.",
            "We ran Reactor A. Pressure stayed flat.",
            "The buyer chose Option C. Delivery slipped.",
            "Tenants moved into Building D. Rents rose.",
            "The parties signed Schedule B. Payment is due in May.",
            "The court admitted Exhibit C. Counsel objected.",
            "Subjects joined Cohort B. Mortality doubled.",
            "The board adopted Plan B. Costs doubled.",
            "The error came from Module C. Restarting cleared it.",
            "Losses rose in Zone A. Workers left.",
            "The film was grown on Substrate A. Dewetting followed.",
            "The defendant is Company X. Damages were denied.",
            // Labels no list holds: nothing says a person is named.
            "Guests moved to Pavilion B. Musicians followed.",
            "The crew sealed Hatch C. Flooding stopped.",
            // Where a name could stand, but nothing says so.
            "The gas was heated by Kiln A. Pressure stayed flat.",
            "The deed was signed by Ada B. Rents rose.",
        ] {
            assert_eq!(screen(t).sentences, 2, "{t:?}");
        }
    }

    /// `see Ada B. B. … Clarke`, `bytes` long.
    fn run_of_initials(bytes: usize) -> String {
        format!("see Ada {}Clarke", "B. ".repeat(bytes / 3))
    }

    #[test]
    fn a_long_run_of_initials_needs_little_stack() {
        let sentences = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(|| screen(&run_of_initials(64 * 1024)).sentences)
            .expect("spawn")
            .join()
            .expect("the screen must not exhaust the stack");
        assert!(sentences > 1, "a run this long is not a name");
    }

    #[test]
    fn time_grows_linearly_with_a_run_of_initials() {
        let best = |bytes: usize| {
            let text = run_of_initials(bytes);
            (0..5)
                .map(|_| {
                    let start = std::time::Instant::now();
                    std::hint::black_box(count_sentences(&text, true));
                    start.elapsed()
                })
                .min()
                .expect("five runs")
        };
        // 8 times the text: about 8 times the work, 64 times if each initial
        // walked back over all the others.
        let (short, long) = (best(32 * 1024), best(256 * 1024));
        assert!(long < short * 24, "{short:?} -> {long:?}");
    }

    /// Single assertions in the shapes that made up most of a 50-atom sample
    /// of what the compound-atom sweep flagged (backlog `705e5980`): surface
    /// and crystallographic notation, scientific notation, a value with its
    /// uncertainty, and an abbreviation followed by a capital or a digit.
    /// Each is ONE assertion and must not screen compound.
    const NOTATION_ATOMS: [&str; 24] = [
        "The Si(100)\u{2212}2\u{d7}1 surface reconstructs at 300 K.",
        "Dimers on Si(100)-2x1 buckle below 120 K.",
        "The Ge(001) c(4\u{d7}2) phase is stable at 80 K.",
        "Growth on the (111) facet proceeds layer by layer at 600 C.",
        "The [110] direction has the lowest barrier of 0.3 eV.",
        "The Si(111)-7\u{d7}7 unit cell holds 12 adatoms.",
        "The rate constant is 1.625 \u{d7} 10^4 M^-1 s^-1 at 298 K.",
        "The diffusion coefficient was 2.3\u{d7}10^-9 m^2/s in water.",
        "The tip apex radius is about 3 x 10^-9 m.",
        "Absorption peaks at 1.5e-3 cm^-1 above 400 K.",
        "The binding yield was 78 \u{b1} 14% across 3 runs.",
        "The barrier is 0.82 \u{b1} 0.05 eV on the 2\u{d7}1 surface.",
        "The measured gap is 1.12 +/- 0.02 eV at 300 K.",
        "As shown in Sec. III, the barrier is 0.8 eV.",
        "The tip is stable, as Fig. 2 shows for 5 scans.",
        "Eq. 4 gives a rate of 10 per second.",
        "The dimer, e.g. The one in the corner, is buckled.",
        "Smith et al. Measured a barrier of 0.7 eV.",
        "Hydrogen passivation, i.e. H termination, lowers reactivity.",
        "Approx. 40 percent of sites were occupied.",
        "Ref. 12 reports the same 2.1 eV barrier.",
        "Si vs. Ge surfaces differ in dimer buckling.",
        "Figs. 3 and 4 show the same 7\u{d7}7 pattern.",
        "The cell, cf. Tab. 2, holds 64 atoms.",
    ];

    /// Genuinely compound controls in the same vocabulary: they must stay
    /// compound after the notation rules. The last five sit on the edge of
    /// those rules: an abbreviation that is also a unit, a symbol or a word
    /// ending a real sentence.
    const COMPOUND_CONTROLS: [&str; 10] = [
        "The Si(100) surface reconstructs at 300 K. The Ge(001) surface does not.",
        "The barrier is 0.8 eV, but the prefactor is unknown.",
        "Dimers buckle below 120 K; adatoms hop above 400 K.",
        "As shown in Sec. III, the barrier is 0.8 eV. The rate is 10 per second.",
        "Group A improved whereas group B declined.",
        "The sample contained Ca. The Mg content was low.",
        "The pulse lasted 30 sec. The tip retracted by 2 nm.",
        "The mixture was 20% by vol. The remainder was water.",
        "We added 2 eq. The mixture turned red.",
        "The target was rich in Cf. The decay heat was high.",
    ];

    #[test]
    fn notation_and_abbreviations_do_not_make_a_claim_compound() {
        let flagged: Vec<(&str, ConjunctScreen)> = NOTATION_ATOMS
            .iter()
            .map(|t| (*t, screen(t)))
            .filter(|(_, s)| s.is_compound())
            .collect();
        assert!(
            flagged.is_empty(),
            "{} of {} single assertions screen compound: {flagged:#?}",
            flagged.len(),
            NOTATION_ATOMS.len()
        );
    }

    #[test]
    fn compound_controls_stay_compound_under_the_notation_rules() {
        for t in COMPOUND_CONTROLS {
            assert!(screen(t).is_compound(), "{t:?}: {:?}", screen(t));
        }
    }

    #[test]
    fn notation_counts_as_one_quantity_or_none() {
        // Surface notation is a name, not a measurement.
        assert_eq!(screen("Si(100)\u{2212}2\u{d7}1").quantities, 0);
        assert_eq!(screen("Si(111)-7x7").quantities, 0);
        assert_eq!(screen("the (111) facet").quantities, 0);
        assert_eq!(screen("the [1\u{304}10] direction").quantities, 0);
        // A citation in square brackets is not a quantity.
        assert_eq!(screen("as reported [12, 14]").quantities, 0);
        // A product or dimension is one quantity.
        assert_eq!(screen("a 2\u{d7}1 cell").quantities, 1);
        assert_eq!(screen("a 3 x 4 mm chip").quantities, 1);
        // Scientific notation is one quantity, however it is written.
        assert_eq!(screen("1.625 \u{d7} 10^4").quantities, 1);
        assert_eq!(screen("2.3\u{d7}10^-9").quantities, 1);
        assert_eq!(screen("6 x 10^{23}").quantities, 1);
        assert_eq!(screen("1.6e-4 and 2.5E4").quantities, 2);
        // A unit exponent is not a quantity.
        assert_eq!(screen("400 cm^-1").quantities, 1);
        assert_eq!(screen("9.8 m s^2").quantities, 1);
        // A value and its uncertainty are one quantity.
        assert_eq!(screen("78 \u{b1} 14%").quantities, 1);
        assert_eq!(screen("1.12 +/- 0.02 eV").quantities, 1);
        assert_eq!(screen("0.82\u{b1}0.05").quantities, 1);
        // A unicode minus range is one, like a dash range.
        assert_eq!(screen("3\u{2212}5 nm").quantities, 1);
        // A figure, equation, section or reference number is a label.
        assert_eq!(screen("Fig. 3 shows 5 nm").quantities, 1);
        assert_eq!(screen("Eq. (4) and Table 2 give 7.5 eV").quantities, 1);
        assert_eq!(screen("see sec. 4 and Tab 2 at 7.5 eV").quantities, 1);
        // A short reference word used as a unit labels nothing.
        assert_eq!(screen("10 sec 5 times").quantities, 2);
        assert_eq!(screen("10 sec. 5 times").quantities, 2);
        assert_eq!(screen("a tab 3 cm wide").quantities, 1);
        // A free-standing parenthesis with a range or list inside is not
        // notation; glued to a symbol it still is.
        assert_eq!(screen("yields of (10-20) percent").quantities, 1);
        assert_eq!(screen("at (3, 4) and (5, 6)").quantities, 4);
        assert_eq!(screen("the Si(1-10) face").quantities, 0);
        assert_eq!(screen("the (0001) basal plane").quantities, 0);
        // A short parenthesised number is still a quantity (an enumeration or
        // a bare count), as before.
        assert_eq!(screen("(1) A, (2) B and (3) C").quantities, 3);
    }

    #[test]
    fn the_screen_does_not_split_sentences_at_abbreviations() {
        for t in [
            "As shown in Sec. III, the barrier is 0.8 eV.",
            "Fig. 2 shows the tip.",
            "Eqs. 3 and 4 agree.",
            "Smith et al. Measured it.",
            "A dimer, e.g. The corner one, buckles.",
            "Hydrogen, i.e. H termination, passivates.",
            "Si vs. Ge differ.",
            "Approx. 40 percent remain.",
            "The film is ca. 30 nm thick.",
            "Eq. (2) and Sec. 4 agree.",
            "As in Ch. IV, it holds.",
            "The rate, cf. Table 2, is low.",
        ] {
            assert_eq!(screen(t).sentences, 1, "{t:?}");
        }
        // An abbreviation that is also a unit, symbol or word keeps a real
        // boundary when no label follows it.
        for t in [
            "The sample contained Ca. The Mg content was low.",
            "The pulse lasted 30 sec. The tip retracted.",
            "It was 20% by vol. The rest was water.",
            "We added 2 eq. The mixture turned red.",
            "It was rich in Cf. The decay heat was high.",
        ] {
            assert_eq!(screen(t).sentences, 2, "{t:?}");
        }
        // A real boundary after an abbreviated sentence still counts, and so
        // does one after an ordinary word.
        assert_eq!(screen("See Fig. 2. The tip is sharp.").sentences, 2);
        assert_eq!(screen("The tip is sharp. Fig. 2 shows it.").sentences, 2);
        // `etc.` and initials are not on the list: they end sentences too
        // often.
        assert_eq!(screen("A, B, etc. The rest failed.").sentences, 2);
    }

    /// [`ends_screen_abbreviation`] as first written: it reads the whole word and
    /// the whole text before it. The reference for the results.
    fn reference_abbreviation(chars: &[char], dot: usize) -> bool {
        let mut start = dot;
        while start > 0 && (chars[start - 1].is_alphabetic() || chars[start - 1] == '.') {
            start -= 1;
        }
        let written: String = chars[start..=dot].iter().collect();
        let word = written.to_lowercase();
        if !SCREEN_ABBREVIATIONS.contains(&word.as_str()) {
            return false;
        }
        if LABEL_ABBREVIATIONS.contains(&word.as_str()) {
            return label_follows(chars, dot);
        }
        if word == "cf." {
            return written == "cf.";
        }
        if word != "al." {
            return true;
        }
        // `et al.`: the word before must be `et`.
        let before: String = chars[..start].iter().collect();
        before
            .trim_end()
            .rsplit(|c: char| !c.is_alphabetic())
            .next()
            .is_some_and(|w| w.eq_ignore_ascii_case("et"))
    }

    /// Asserts that every `.` of `text` gets the reference's answer.
    fn assert_matches_reference(text: &str) {
        let chars: Vec<char> = text.chars().collect();
        for dot in (0..chars.len()).filter(|&i| chars[i] == '.') {
            assert_eq!(
                ends_screen_abbreviation(&chars, dot),
                reference_abbreviation(&chars, dot),
                "the dot at {dot} of {text:?}"
            );
        }
    }

    #[test]
    fn the_abbreviation_check_keeps_its_results_at_the_edges() {
        // The gap between `et` and `al.` has no limit.
        let gap = " ".repeat(10_000);
        for (text, ends) in [
            ("approx.", true),
            ("1approx.", true),
            ("xapprox.", false),
            (".approx.", false),
            ("e.g.", true),
            ("a.e.g.", false),
            ("cf.", true),
            ("Cf.", false),
            ("al.", false),
            ("et al.", true),
            ("ET AL.", true),
            ("x.et al.", true),
            ("set al.", false),
            ("\u{e9}et al.", false),
            ("t al.", false),
            ("et, al.", false),
            ("et-al.", false),
            ("et. al.", false),
            ("et\u{a0}\n\tal.", true),
            (&format!("et{gap}al."), true),
            (&format!("met{gap}al."), false),
        ] {
            let chars: Vec<char> = text.chars().collect();
            assert_eq!(
                ends_screen_abbreviation(&chars, chars.len() - 1),
                ends,
                "{text:?}"
            );
            assert_matches_reference(text);
        }
    }

    /// A piece of a text in which abbreviations, and near misses of them, are
    /// common.
    fn piece() -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::prelude::*;
        prop_oneof![
            4 => prop::sample::select(SCREEN_ABBREVIATIONS.to_vec()).prop_map(str::to_owned),
            1 => prop::sample::select(SCREEN_ABBREVIATIONS.to_vec()).prop_map(str::to_uppercase),
            4 => prop::sample::select(vec![
                "et", "ET", "Et", "al.", "Al.", "et al.", "Cf.", "Sec.", "a.", "x", "s", "e", "t",
                "\u{130}", "\u{e9}", ".", "4", "(2)", "III", ",", "-", "The",
            ])
            .prop_map(str::to_owned),
            4 => prop::sample::select(vec![" ", "  ", "     ", "\t", "\n", "\u{a0}"])
                .prop_map(str::to_owned),
            1 => any::<char>().prop_map(String::from),
        ]
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4096))]

        #[test]
        fn the_abbreviation_check_matches_its_reference(
            pieces in proptest::collection::vec(piece(), 0..12)
        ) {
            assert_matches_reference(&pieces.concat());
        }
    }

    /// Characters the abbreviation check reads backwards over all the dots of
    /// `text`.
    fn abbreviation_reads(text: &str) -> usize {
        let chars: Vec<char> = text.chars().collect();
        let mut reads = 0;
        for dot in (0..chars.len()).filter(|&i| chars[i] == '.') {
            let before = chars[..dot].iter().rev().copied().inspect(|_| reads += 1);
            is_screen_abbreviation(before, || false);
        }
        reads
    }

    #[test]
    fn the_abbreviation_check_reads_linearly_many_characters() {
        for unit in [
            "a.",
            "e.g.",
            "et al. ",
            "al. ",
            "et          al. ",
            "approx.",
        ] {
            for repeats in [100, 10_000] {
                let text = unit.repeat(repeats);
                let (reads, size) = (abbreviation_reads(&text), text.chars().count());
                assert!(
                    reads <= size * LONGEST_SCREEN_ABBREVIATION,
                    "{reads} reads for {size} characters of {unit:?}"
                );
            }
        }
        // One wide gap is read once.
        let gap = format!("et{}al.", " ".repeat(10_000));
        assert!(abbreviation_reads(&gap) <= gap.len());
    }

    #[test]
    fn looks_atomic_keeps_counting_abbreviation_boundaries() {
        // The abbreviation rule is the screen's only. `sentence_count` and
        // `looks_atomic` decide what `decompose_claims` skips, and they keep
        // erring toward a boundary (see `sentence_count`).
        assert_eq!(sentence_count("As shown in Sec. III, it holds."), 2);
        assert!(!looks_atomic("As shown in Sec. III, it holds."));
        assert_eq!(sentence_count("Fig. 2 shows the tip."), 2);
    }

    #[test]
    fn the_count_is_never_below_the_sentence_count() {
        for t in [
            "",
            "One.",
            "One. Two. Three.",
            "- a\n- b\n- c",
            "A rose, and B fell; C held at 3, 4, 5 and 6.",
        ] {
            let s = screen(t);
            assert!(s.conjunct_count >= s.sentences, "{t:?}: {s:?}");
        }
        assert_eq!(screen(""), ConjunctScreen::default());
    }

    // ── conjunct_estimate ────────────────────────────────────────────────────

    fn est(text: &str) -> (usize, Vec<&'static str>) {
        let e = conjunct_estimate(text);
        (e.count, e.signals)
    }

    #[test]
    fn split_matches_count() {
        for t in [
            "",
            "   ",
            "Gravity bends light",
            "Gravity bends light. Time dilates near mass.",
            "Is it true? Yes! It is.",
            "Version 3.5 of epigraph.io ships in Q3.",
            "apples, pears, etc. are fruit",
            "- first point\n- second point",
            "First line.\nSecond line.",
            "Only line.\n\n",
            "He said \"stop.\" Then it stopped.\n\nlast line",
        ] {
            assert_eq!(
                split_sentences(t).len(),
                sentence_count(t),
                "split_sentences and sentence_count disagree on {t:?}"
            );
        }
        assert_eq!(
            split_sentences("First line.\nSecond one. Third."),
            vec!["First line.", "Second one.", "Third."]
        );
    }

    #[test]
    fn a_single_assertion_estimates_one_with_no_signal() {
        for t in [
            "Water boils at 100 C at sea level.",
            "The rotor arm friction coefficient is about 4e-22 N m s.",
            // Coordinated NOUN phrases, one predicate.
            "Claims and edges are tenanted by owner group.",
            "Protein A binds B and C.",
            // Coordinated adjectives.
            "The scaffold is longer and stiffer than the staple strands.",
            // A numeric range.
            "The yield was between 3 and 5 percent when the buffer was fresh.",
            // Modifiers ending in -ed are not finite verbs.
            "Retired edges and deprecated claims are hidden from recall.",
            // A disjunction asserts neither side.
            "The run fails or the token is refused.",
            // Punctuation inside parentheses cuts nothing.
            "The effect was significant (p < 0.05; n = 12 and 14).",
            // An imperative protocol step with a compound object.
            "Mix the scaffold and the staples in folding buffer.",
        ] {
            assert_eq!(est(t), (1, vec![]), "{t:?}");
            assert!(!conjunct_estimate(t).compound_suspect(), "{t:?}");
        }
    }

    #[test]
    fn blank_text_estimates_zero() {
        assert_eq!(est(""), (0, vec![]));
        assert_eq!(est("  \n "), (0, vec![]));
    }

    #[test]
    fn sentences_are_summed() {
        assert_eq!(
            est("Gravity bends light. Time dilates near mass."),
            (2, vec![SIGNAL_SENTENCES])
        );
        assert_eq!(
            est("- the sweep is read-only\n- labels are written by the caller\n- nothing is superseded"),
            (3, vec![SIGNAL_SENTENCES])
        );
    }

    #[test]
    fn semicolons_outside_parentheses_cut() {
        assert_eq!(
            est("Folding buffer: Tris 50 mM; NaCl 100 mM; MgCl2 12.5 mM."),
            (3, vec![SIGNAL_SEMICOLON])
        );
        assert_eq!(
            est("The migration adds the column; the backfill fills it."),
            (2, vec![SIGNAL_SEMICOLON])
        );
        // A trailing semicolon adds no empty piece.
        assert_eq!(est("The migration adds the column;"), (1, vec![]));
    }

    #[test]
    fn coordination_counts_only_parts_with_a_finite_verb() {
        // Two full clauses.
        assert_eq!(
            est("The test passed and the build failed."),
            (2, vec![SIGNAL_COORDINATION])
        );
        // Shared subject, two predicates.
        assert_eq!(
            est("The inhibitor increased the folding yield and decreased aggregation."),
            (2, vec![SIGNAL_COORDINATION])
        );
        assert_eq!(
            est("Magnesium stabilises the lattice but EDTA is required for release."),
            // `stabilises` is outside the closed list: one part counts.
            (1, vec![])
        );
        assert_eq!(
            est("Magnesium is needed for folding but EDTA is required for release."),
            (2, vec![SIGNAL_COORDINATION])
        );
        assert_eq!(
            est("Salt and pepper are spices and sugar is sweet, whereas vinegar is sour."),
            (3, vec![SIGNAL_COORDINATION])
        );
        // The estimate and `looks_atomic` are independent rules.
        assert!(looks_atomic("The test passed and the build failed."));
        assert!(conjunct_estimate("The test passed and the build failed.").compound_suspect());
    }

    #[test]
    fn inline_enumerations_count_their_items() {
        assert_eq!(
            est("The screen reports (1) the sentence count, (2) the clause count and (3) the signals."),
            (3, vec![SIGNAL_ENUMERATION])
        );
        assert_eq!(
            est("Three failure modes: (a) no token, (b) wrong scope, (c) expired grant."),
            (3, vec![SIGNAL_ENUMERATION])
        );
        assert_eq!(
            est("Two phases: (i) spine ingest, (ii) atom extraction."),
            (2, vec![SIGNAL_ENUMERATION])
        );
        // One label is a reference, not a list; and a run must start at 1.
        assert_eq!(est("The result of step (2) is reused."), (1, vec![]));
        assert_eq!(est("See equation (1) for the definition."), (1, vec![]));
    }

    /// A participial phrase is not a clause: `measured under …` modifies the
    /// subject, and the coordinated nouns inside it cut nothing.
    #[test]
    fn a_participial_phrase_is_not_a_clause() {
        assert_eq!(
            est(
                "The rotor arm, measured under several buffer conditions and temperatures, \
                 turns with a friction coefficient of about 4e-22 N m s."
            ),
            (1, vec![])
        );
        // `by` stays finite: the common quantitative phrasing must count.
        assert_eq!(
            est("The folding yield increased by 20% and aggregation decreased by half."),
            (2, vec![SIGNAL_COORDINATION])
        );
    }

    /// The documented false positive, pinned so a change to the `-ed` rule
    /// has to update the doc comment with it.
    #[test]
    fn a_participle_after_a_conjunction_is_a_known_false_positive() {
        assert_eq!(
            est("The kit contains buffer and prepared slides."),
            (2, vec![SIGNAL_COORDINATION])
        );
    }

    #[test]
    fn respectively_binds_two_referents() {
        assert_eq!(
            est("The melting points of the two designs were 52 C and 58 C, respectively."),
            (2, vec![SIGNAL_RESPECTIVELY])
        );
    }

    #[test]
    fn signals_combine_in_fixed_order() {
        let e = conjunct_estimate(
            "The first run passed and the second run failed; the cause was a stale token. \
             Retries were disabled.",
        );
        assert_eq!(e.count, 4);
        assert_eq!(
            e.signals,
            vec![SIGNAL_SENTENCES, SIGNAL_SEMICOLON, SIGNAL_COORDINATION]
        );
        assert!(e.compound_suspect());
    }
}

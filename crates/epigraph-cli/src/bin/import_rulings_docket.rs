//! `import_rulings_docket`: loads a JSON export of rulings-docket dossiers and
//! rulings into EpiGraph through the rulings write API (backlog f717ae8c).
//!
//! The Rulings Docket lists its items (current claims, not labelled
//! `operator-ruling` or `decision-record`, that carry `docket`, or both
//! `decision` and `backlog`, or `decision-needed` or `graph_conflict`, or have
//! a dossier or a ruling; `epigraph-api` `routes/rulings_docket.rs`). Each item can carry a DOSSIER (a companion claim
//! labelled `ruling-dossier`) and RULINGS (claims labelled `operator-ruling`),
//! both owned by the operators' TEAM group. This command imports dossiers and
//! rulings that already exist outside the graph, through the same two routes
//! the Explorer writes with:
//!
//! * `PUT  /api/v1/rulings/docket/:item_id/dossier` with `{group_id, dossier}`
//!   (the dossier without its `item_id`), for every dossier, first;
//! * `POST /api/v1/rulings/docket/:item_id/ruling` with
//!   `{group_id, choice, note, ruled_at}`, for every ruling, keeping each
//!   ruling's historical `ruled_at`.
//!
//! It is plain HTTP: the command links no route code, so it builds whether or
//! not the server it talks to has the write API yet.
//!
//! The input file is `{"dossiers": [..], "rulings": [..]}`:
//!
//! ```text
//! dossier: {item_id: uuid, question: string, background: string,
//!           options: [{key, label, consequence, effort, follow_up}],
//!           recommendation: {option_key, rationale} | null,
//!           cluster: string | null,
//!           stakes?: string (0..=4000 chars) | null,
//!           context?: [{kind: graph|code|doc|pr|arch_review,
//!                       ref: string (1..=500 chars), title: string (1..=500),
//!                       excerpt?: string (0..=2000), why?: string (0..=500),
//!                       claim_id?: uuid | null}] (0..=20 entries)}
//! ruling:  {item_id: uuid, choice: string (1..=200 chars),
//!           note: string (0..=20000 bytes), ruled_at: RFC 3339,
//!           option_label?: string (0..=200 chars) | null,
//!           legacy_claim_ids?: [uuid] (0..=20, distinct, not item_id) | null}
//! ```
//!
//! `option_label` is the chosen option's label as the operator saw it; the
//! server stores it beside the ruling, outside the content, so it does not
//! change which ruling a re-run matches (and a re-run does not add it to a
//! ruling already written without it). `legacy_claim_ids` names earlier claims
//! that recorded the same decision: the server links the ruling to each
//! (`legacy -derived_from-> ruling`), on a re-run too, so sending the same
//! rulings again with the ids under the same token adds the links. A row
//! without the two keys is sent exactly as before they existed, so the command
//! still works against a server that does not know them.
//!
//! `stakes` and `context` are optional. A dossier without them (or with a
//! blank stakes and an empty context) is sent without the two keys, exactly
//! as before they existed, so its digest on the server does not change.
//!
//! One item may have several dossiers in the file: they are written in file
//! order, so put the oldest first and the current one last (the newest
//! written is the item's dossier, the others its history). Two rows with the
//! same item AND the same dossier are refused: the server would take the
//! second for a re-submit of the first and keep the order it already has.
//!
//! The WHOLE file is validated before anything is written: every bad row is
//! reported by its kind and index, and a file with any bad row writes nothing.
//! No message ever quotes dossier or ruling text (questions, notes and so on
//! are private); a message names the row, the field and the problem only. The
//! token is never printed and never taken from argv.
//!
//! The server takes a RULING only from a registered human operator's own token
//! and answers 403 to any other, so a file with rulings needs that token; an
//! agent's token can write the dossiers.
//!
//! A refused row (any 4xx but 401) is counted and the run goes on, 403
//! included: the server refuses one item with 403 when the caller may read it
//! but may not write the edge to it (an item private to a group the caller only
//! reads). A 401 (the token itself is refused) stops the run, and so does a
//! streak of 403s on `--max-403-streak` distinct items in a row, which is what a
//! wrong `--group-id` (a group the caller does not write to) looks like, or,
//! on rulings, a token that is not the operator's own.
//!
//! `--check-items` writes nothing. It reads the token's agent once (`GET
//! /api/v1/agents/me`) and each row's item once (`GET
//! /api/v1/rulings/docket/:item_id`, and on a 404 `GET
//! /api/v1/claims/:item_id` to tell an unreadable item from a claim that is
//! not a docket item) and reports, by row, what a run would meet: a 404 or a
//! 400 refusal, an item that already holds ANOTHER dossier (the row would be
//! written as its newest, so run a history file only for items without one)
//! or another ruling, and rows the server already holds. A ruling is present
//! only when the token's agent wrote one with the same choice and note; one
//! that only another author wrote is flagged (a run would write a second
//! copy), and one owned by another group, or superseded by a later ruling and
//! sent with a different `ruled_at`, is a would-be 409. Dossiers are compared
//! as JSON only: the docket read names no dossier's author or owner, so a
//! dossier another token wrote reads as present although a run would write a
//! second copy, or answer 409 when another group owns it. It cannot predict a
//! 403 either.
//!
//! Exit status: 0 when every attempted row was created or unchanged (with
//! `--check-items`: every row is new or already present); 1 when a row was
//! refused, failed after retries, or the run stopped early (with
//! `--check-items`: a row would be refused, meets another dossier or ruling,
//! or could not be checked); 2 when the arguments, the token or the file are
//! unusable (nothing was written).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use chrono::{DateTime, FixedOffset, SecondsFormat};
use clap::Parser;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

/// Longest ruling choice the write API accepts, in characters.
const CHOICE_MAX_CHARS: usize = 200;
/// Longest ruling note the write API accepts, in bytes.
const NOTE_MAX_BYTES: usize = 20_000;
/// Longest ruling `option_label` the write API accepts, in characters.
const OPTION_LABEL_MAX_CHARS: usize = 200;
/// Most `legacy_claim_ids` the write API accepts on one ruling.
const LEGACY_IDS_MAX: usize = 20;
/// Longest dossier `stakes` the write API accepts, in characters.
const STAKES_MAX_CHARS: usize = 4_000;
/// Most `context` entries the write API accepts on one dossier.
const CONTEXT_MAX_ENTRIES: usize = 20;
/// Longest context `excerpt` the write API accepts, in characters.
const EXCERPT_MAX_CHARS: usize = 2_000;
/// Longest context `ref`, `title` or `why` the write API accepts, in
/// characters.
const CONTEXT_FIELD_MAX_CHARS: usize = 500;
/// The context kinds the write API accepts.
const CONTEXT_KINDS: [&str; 5] = ["graph", "code", "doc", "pr", "arch_review"];
/// Attempts per row on a transport error, a 429 or a 5xx (the write commits
/// claim and edge in one transaction, and a re-submit is idempotent, so a
/// retry cannot write a row twice).
const ATTEMPTS: u32 = 3;
/// Longest wait a `Retry-After` header can ask for before the next attempt.
const RETRY_AFTER_MAX: Duration = Duration::from_secs(60);

/// Import a private JSON export of rulings-docket dossiers and rulings through
/// the rulings write API.
///
/// Dossiers are written first (PUT .../docket/<item_id>/dossier), in file
/// order (several for one item: oldest first, the current one last), then rulings
/// (POST .../docket/<item_id>/ruling) with their historical ruled_at. The whole
/// file is validated before any write; a bad row is reported by its index and
/// field only, never by its text. A re-run is idempotent: rows the server
/// already holds come back unchanged and nothing new is written. A refused row
/// (4xx, 403 included: one item can be private to a group the caller only
/// reads) is counted and the run goes on. A 401 stops the run (the token is
/// refused), and so do 403s on --max-403-streak distinct items in a row (a
/// wrong --group-id is refused 403 on every row, and so is every ruling on a
/// token that is not a registered operator's own).
///
/// AUTHORSHIP: run it with YOUR OWN operator token. The server takes a ruling
/// from no other kind: a registered human operator's, not an agent's. It records the
/// token's principal as the author of every dossier and ruling it writes; the
/// owner is the team group given by --group-id. The server recognises a
/// re-submit by (content, author), so a re-run under a DIFFERENT operator's
/// token writes every ruling again as that operator's.
///
/// TOKEN: read from --token-file <path>, else from the EPIGRAPH_TOKEN
/// environment variable. There is no flag that takes the token itself, so it
/// never appears on a command line or in a process listing, and it is never
/// printed.
///
/// PRIVACY: the export holds private dossier and ruling text. Never commit it
/// to a repository (the repository this command lives in is public). Keep it
/// outside any checkout; the repository's .gitignore also ignores files named
/// rulings-docket-export*.json.
#[derive(Debug, Parser)]
#[command(name = "import_rulings_docket", version)]
struct Args {
    /// The JSON export to import: {"dossiers": [...], "rulings": [...]}.
    #[arg(long, value_name = "PATH")]
    file: PathBuf,

    /// Base URL of the EpiGraph API.
    #[arg(long, value_name = "URL", default_value = "http://localhost:8080")]
    api_url: String,

    /// UUID of the team group that owns every imported dossier and ruling
    /// (a team group the caller writes to; never a personal group).
    #[arg(long, value_name = "UUID")]
    group_id: Uuid,

    /// File holding the operator's bearer token (else EPIGRAPH_TOKEN is read).
    #[arg(long, value_name = "PATH")]
    token_file: Option<PathBuf>,

    /// Validate the file and print its counts; send nothing (no token needed).
    #[arg(long, conflicts_with = "check_items")]
    dry_run: bool,

    /// Write nothing: read each row's item from the docket (GET
    /// .../docket/<item_id>, one read per distinct item; needs the token) and
    /// report, by row, what a run would meet: an item the token cannot read
    /// (the write would be refused 404), a claim that is not a current docket
    /// item (400), an item that already holds another dossier (the row would
    /// become its newest, over a dossier written earlier) or another ruling,
    /// and rows already present (a run answers them unchanged; a ruling only
    /// when the token's agent wrote it, for --group-id). Exits 0 when every
    /// row is new or present, else 1. It cannot predict a 403 (a group the
    /// token does not write, an item private to a group it only reads), nor a
    /// dossier another token wrote (it reads as present).
    #[arg(long)]
    check_items: bool,

    /// Write at most N dossiers and at most N rulings (the first N of each, in
    /// file order). The whole file is still validated.
    #[arg(long, value_name = "N")]
    limit: Option<usize>,

    /// Stop the run once rows on N distinct items in a row are refused 403 (a
    /// group the token cannot write to); 0 never stops. A 403 on a single item
    /// is a per-row refusal and the run goes on.
    #[arg(long, value_name = "N", default_value_t = 10)]
    max_403_streak: usize,
}

// ── Validated rows ──────────────────────────────────────────────────────────

/// One option of a dossier, as the write API takes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DossierOption {
    key: String,
    label: String,
    consequence: String,
    effort: String,
    follow_up: String,
}

/// A dossier's recommendation, as the write API takes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Recommendation {
    option_key: String,
    rationale: String,
}

/// One evidence entry of a dossier's `context`, as the write API takes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ContextEntry {
    kind: String,
    #[serde(rename = "ref")]
    reference: String,
    title: String,
    excerpt: String,
    why: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    claim_id: Option<Uuid>,
}

/// The dossier body of the PUT: the dossier WITHOUT its `item_id` (the item
/// is the route's path parameter). `stakes` and `context` are left out when
/// absent, so a dossier without them is the body it was before they existed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DossierBody {
    question: String,
    background: String,
    options: Vec<DossierOption>,
    recommendation: Option<Recommendation>,
    cluster: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stakes: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    context: Vec<ContextEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DossierRow {
    item_id: Uuid,
    dossier: DossierBody,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RulingRow {
    item_id: Uuid,
    choice: String,
    note: String,
    ruled_at: DateTime<FixedOffset>,
    /// Absent when blank, as the server stores it.
    option_label: Option<String>,
    legacy_claim_ids: Vec<Uuid>,
}

#[derive(Debug, Default)]
struct Docket {
    dossiers: Vec<DossierRow>,
    rulings: Vec<RulingRow>,
}

// ── Validation ──────────────────────────────────────────────────────────────

/// The JSON type of a value, for an error message that must not quote it.
fn kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

/// A key safe to repeat in a message: a short identifier. Anything else (a
/// key that could be text) is not repeated.
fn printable_key(k: &str) -> String {
    let ok = !k.is_empty()
        && k.len() <= 40
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if ok {
        format!("`{k}`")
    } else {
        "(a key that is not a short identifier)".to_string()
    }
}

/// Collects every validation problem of a file, each as `<path>: <problem>`.
#[derive(Default)]
struct Problems(Vec<String>);

impl Problems {
    fn push(&mut self, path: &str, problem: impl AsRef<str>) {
        self.0.push(format!("{path}: {}", problem.as_ref()));
    }

    /// `v` as an object whose keys are exactly `fields`; a missing or unknown
    /// key is a problem. `None` when `v` is not an object.
    fn object<'a>(
        &mut self,
        v: &'a Value,
        path: &str,
        fields: &[&str],
    ) -> Option<&'a Map<String, Value>> {
        self.object_with(v, path, fields, &[])
    }

    /// `v` as an object with every key of `fields`, any of `optional`, and
    /// no other; a missing or unknown key is a problem. `None` when `v` is
    /// not an object.
    fn object_with<'a>(
        &mut self,
        v: &'a Value,
        path: &str,
        fields: &[&str],
        optional: &[&str],
    ) -> Option<&'a Map<String, Value>> {
        let Value::Object(map) = v else {
            self.push(path, format!("expected an object, found {}", kind(v)));
            return None;
        };
        for f in fields {
            if !map.contains_key(*f) {
                self.push(path, format!("missing field `{f}`"));
            }
        }
        for k in map.keys() {
            if !fields.contains(&k.as_str()) && !optional.contains(&k.as_str()) {
                self.push(path, format!("unknown field {}", printable_key(k)));
            }
        }
        Some(map)
    }

    /// The string field `key` of `map`, at most `max` characters and not
    /// blank unless `may_be_blank`; a problem otherwise (absent fields were
    /// reported by [`Problems::object`]).
    fn bounded(
        &mut self,
        map: &Map<String, Value>,
        key: &str,
        path: &str,
        max: usize,
        may_be_blank: bool,
    ) -> Option<String> {
        let s = self.string(map, key, path)?;
        let n = s.chars().count();
        if !may_be_blank && s.trim().is_empty() {
            self.push(&format!("{path}.{key}"), "is empty");
            return None;
        }
        if n > max {
            self.push(
                &format!("{path}.{key}"),
                format!("has {n} characters; the limit is {max}"),
            );
            return None;
        }
        Some(s.to_string())
    }

    /// The string field `key` of `map` (absent fields were reported by
    /// [`Problems::object`]).
    fn string<'a>(
        &mut self,
        map: &'a Map<String, Value>,
        key: &str,
        path: &str,
    ) -> Option<&'a str> {
        match map.get(key)? {
            Value::String(s) => Some(s),
            other => {
                self.push(
                    &format!("{path}.{key}"),
                    format!("expected a string, found {}", kind(other)),
                );
                None
            }
        }
    }

    fn uuid(&mut self, map: &Map<String, Value>, key: &str, path: &str) -> Option<Uuid> {
        let s = self.string(map, key, path)?;
        match Uuid::parse_str(s) {
            Ok(id) => Some(id),
            Err(_) => {
                self.push(&format!("{path}.{key}"), "is not a UUID");
                None
            }
        }
    }
}

fn validate_option(p: &mut Problems, v: &Value, path: &str) -> Option<DossierOption> {
    let fields = ["key", "label", "consequence", "effort", "follow_up"];
    let map = p.object(v, path, &fields)?;
    let key = p.string(map, "key", path);
    let label = p.string(map, "label", path);
    let consequence = p.string(map, "consequence", path);
    let effort = p.string(map, "effort", path);
    let follow_up = p.string(map, "follow_up", path);
    if key.is_some_and(|k| k.trim().is_empty()) {
        p.push(&format!("{path}.key"), "is empty");
        return None;
    }
    Some(DossierOption {
        key: key?.to_string(),
        label: label?.to_string(),
        consequence: consequence?.to_string(),
        effort: effort?.to_string(),
        follow_up: follow_up?.to_string(),
    })
}

fn validate_context_entry(p: &mut Problems, v: &Value, path: &str) -> Option<ContextEntry> {
    let map = p.object_with(
        v,
        path,
        &["kind", "ref", "title"],
        &["excerpt", "why", "claim_id"],
    )?;
    let kind = p.string(map, "kind", path);
    if kind.is_some_and(|k| !CONTEXT_KINDS.contains(&k)) {
        p.push(
            &format!("{path}.kind"),
            format!("must be one of {}", CONTEXT_KINDS.join(", ")),
        );
    }
    let reference = p.bounded(map, "ref", path, CONTEXT_FIELD_MAX_CHARS, false);
    let title = p.bounded(map, "title", path, CONTEXT_FIELD_MAX_CHARS, false);
    let excerpt = match map.get("excerpt") {
        None | Some(Value::Null) => Some(String::new()),
        Some(_) => p.bounded(map, "excerpt", path, EXCERPT_MAX_CHARS, true),
    };
    let why = match map.get("why") {
        None | Some(Value::Null) => Some(String::new()),
        Some(_) => p.bounded(map, "why", path, CONTEXT_FIELD_MAX_CHARS, true),
    };
    let claim_id = match map.get("claim_id") {
        None | Some(Value::Null) => Some(None),
        Some(_) => p.uuid(map, "claim_id", path).map(Some),
    };
    Some(ContextEntry {
        kind: kind.filter(|k| CONTEXT_KINDS.contains(k))?.to_string(),
        reference: reference?,
        title: title?,
        excerpt: excerpt?,
        why: why?,
        claim_id: claim_id?,
    })
}

fn validate_dossier(p: &mut Problems, v: &Value, path: &str) -> Option<DossierRow> {
    let fields = [
        "item_id",
        "question",
        "background",
        "options",
        "recommendation",
        "cluster",
    ];
    let map = p.object_with(v, path, &fields, &["stakes", "context"])?;
    let before = p.0.len();

    let item_id = p.uuid(map, "item_id", path);
    let question = p.string(map, "question", path);
    if question.is_some_and(|q| q.trim().is_empty()) {
        p.push(&format!("{path}.question"), "is empty");
    }
    let background = p.string(map, "background", path);

    let mut options = Vec::new();
    match map.get("options") {
        None => {}
        Some(Value::Array(items)) => {
            let mut seen: HashMap<&str, usize> = HashMap::new();
            for (j, item) in items.iter().enumerate() {
                let opath = format!("{path}.options[{j}]");
                if let Some(opt) = validate_option(p, item, &opath) {
                    options.push(opt);
                }
                if let Some(Value::String(k)) = item.get("key") {
                    if let Some(first) = seen.insert(k.as_str(), j) {
                        p.push(
                            &format!("{opath}.key"),
                            format!("repeats the key of options[{first}]"),
                        );
                    }
                }
            }
        }
        Some(other) => p.push(
            &format!("{path}.options"),
            format!("expected an array, found {}", kind(other)),
        ),
    }

    let recommendation = match map.get("recommendation") {
        None | Some(Value::Null) => None,
        Some(r) => {
            let rpath = format!("{path}.recommendation");
            let rmap = p.object(r, &rpath, &["option_key", "rationale"]);
            match rmap {
                Some(rmap) => {
                    let option_key = p.string(rmap, "option_key", &rpath);
                    let rationale = p.string(rmap, "rationale", &rpath);
                    if let Some(k) = option_key {
                        if !options.iter().any(|o| o.key == k) {
                            p.push(
                                &format!("{rpath}.option_key"),
                                "names no option of this dossier",
                            );
                        }
                    }
                    match (option_key, rationale) {
                        (Some(k), Some(r)) => Some(Recommendation {
                            option_key: k.to_string(),
                            rationale: r.to_string(),
                        }),
                        _ => None,
                    }
                }
                None => None,
            }
        }
    };

    let cluster = match map.get("cluster") {
        None | Some(Value::Null) => None,
        Some(Value::String(c)) if c.trim().is_empty() => {
            p.push(
                &format!("{path}.cluster"),
                "is empty (use null for no cluster)",
            );
            None
        }
        Some(Value::String(c)) => Some(c.clone()),
        Some(other) => {
            p.push(
                &format!("{path}.cluster"),
                format!("expected a string or null, found {}", kind(other)),
            );
            None
        }
    };

    // A blank stakes is no stakes, as the server stores it.
    let stakes = match map.get("stakes") {
        None | Some(Value::Null) => None,
        Some(_) => p
            .bounded(map, "stakes", path, STAKES_MAX_CHARS, true)
            .filter(|s| !s.trim().is_empty()),
    };

    let mut context = Vec::new();
    match map.get("context") {
        None | Some(Value::Null) => {}
        Some(Value::Array(entries)) => {
            if entries.len() > CONTEXT_MAX_ENTRIES {
                p.push(
                    &format!("{path}.context"),
                    format!(
                        "has {} entries; the limit is {CONTEXT_MAX_ENTRIES}",
                        entries.len()
                    ),
                );
            }
            for (j, entry) in entries.iter().enumerate() {
                if let Some(e) = validate_context_entry(p, entry, &format!("{path}.context[{j}]")) {
                    context.push(e);
                }
            }
        }
        Some(other) => p.push(
            &format!("{path}.context"),
            format!("expected an array, found {}", kind(other)),
        ),
    }

    if p.0.len() > before {
        return None;
    }
    Some(DossierRow {
        item_id: item_id?,
        dossier: DossierBody {
            question: question?.to_string(),
            background: background?.to_string(),
            options,
            recommendation,
            cluster,
            stakes,
            context,
        },
    })
}

/// A ruling row's optional `legacy_claim_ids`: an array of distinct UUIDs,
/// none of them the row's own item, at most [`LEGACY_IDS_MAX`].
fn validate_legacy_ids(
    p: &mut Problems,
    map: &Map<String, Value>,
    item_id: Option<Uuid>,
    path: &str,
) -> Vec<Uuid> {
    let field = format!("{path}.legacy_claim_ids");
    let entries = match map.get("legacy_claim_ids") {
        None | Some(Value::Null) => return Vec::new(),
        Some(Value::Array(a)) => a,
        Some(other) => {
            p.push(&field, format!("expected an array, found {}", kind(other)));
            return Vec::new();
        }
    };
    if entries.len() > LEGACY_IDS_MAX {
        p.push(
            &field,
            format!(
                "has {} entries; the limit is {LEGACY_IDS_MAX}",
                entries.len()
            ),
        );
    }
    let mut ids = Vec::new();
    let mut seen: HashMap<Uuid, usize> = HashMap::new();
    for (j, v) in entries.iter().enumerate() {
        let at = format!("{field}[{j}]");
        let Some(id) = v.as_str().and_then(|s| Uuid::parse_str(s).ok()) else {
            p.push(&at, "is not a UUID");
            continue;
        };
        if Some(id) == item_id {
            p.push(
                &at,
                "is the ruling's own item; name the earlier ruling claims",
            );
        } else if let Some(first) = seen.insert(id, j) {
            p.push(&at, format!("repeats legacy_claim_ids[{first}]"));
        } else {
            ids.push(id);
        }
    }
    ids
}

fn validate_ruling(p: &mut Problems, v: &Value, path: &str) -> Option<RulingRow> {
    let map = p.object_with(
        v,
        path,
        &["item_id", "choice", "note", "ruled_at"],
        &["option_label", "legacy_claim_ids"],
    )?;
    let before = p.0.len();

    let item_id = p.uuid(map, "item_id", path);
    let choice = p.string(map, "choice", path);
    if let Some(c) = choice {
        let n = c.chars().count();
        if c.trim().is_empty() || n > CHOICE_MAX_CHARS {
            p.push(
                &format!("{path}.choice"),
                format!("must be 1..={CHOICE_MAX_CHARS} characters and not blank (has {n})"),
            );
        }
    }
    let note = p.string(map, "note", path);
    if let Some(n) = note {
        if n.len() > NOTE_MAX_BYTES {
            p.push(
                &format!("{path}.note"),
                format!("is {} bytes; the limit is {NOTE_MAX_BYTES}", n.len()),
            );
        }
    }
    let ruled_at =
        p.string(map, "ruled_at", path)
            .and_then(|s| match DateTime::parse_from_rfc3339(s) {
                Ok(t) => Some(t),
                Err(_) => {
                    p.push(&format!("{path}.ruled_at"), "is not an RFC 3339 timestamp");
                    None
                }
            });
    let option_label = match map.get("option_label") {
        None | Some(Value::Null) => None,
        Some(_) => p
            .bounded(map, "option_label", path, OPTION_LABEL_MAX_CHARS, true)
            .filter(|l| !l.trim().is_empty()),
    };
    let legacy_claim_ids = validate_legacy_ids(p, map, item_id, path);

    if p.0.len() > before {
        return None;
    }
    Some(RulingRow {
        item_id: item_id?,
        choice: choice?.to_string(),
        note: note?.to_string(),
        ruled_at: ruled_at?,
        option_label,
        legacy_claim_ids,
    })
}

/// Parses and validates a whole export. `Err` lists every problem; no message
/// quotes a value from the file.
fn validate(bytes: &[u8]) -> Result<Docket, Vec<String>> {
    let root: Value = match serde_json::from_slice(bytes) {
        Ok(v) => v,
        Err(e) => {
            // serde_json's position and class only: its message can quote input.
            return Err(vec![format!(
                "file: not valid JSON ({:?} error at line {} column {})",
                e.classify(),
                e.line(),
                e.column()
            )]);
        }
    };

    let mut p = Problems::default();
    let Some(top) = p.object(&root, "file", &["dossiers", "rulings"]) else {
        return Err(p.0);
    };

    let mut docket = Docket::default();
    let array = |p: &mut Problems, key: &str| -> Vec<Value> {
        match top.get(key) {
            Some(Value::Array(a)) => a.clone(),
            Some(other) => {
                p.push(key, format!("expected an array, found {}", kind(other)));
                Vec::new()
            }
            None => Vec::new(),
        }
    };
    let dossiers = array(&mut p, "dossiers");
    let rulings = array(&mut p, "rulings");

    // One item may carry several dossiers (its history, oldest first); the
    // same dossier twice on one item is refused, keyed by its PUT body as the
    // server keys a re-submit (the dossier's content digest).
    let mut dossier_seen: HashMap<(Uuid, String), usize> = HashMap::new();
    for (i, v) in dossiers.iter().enumerate() {
        let path = format!("dossiers[{i}]");
        if let Some(row) = validate_dossier(&mut p, v, &path) {
            let body = serde_json::to_string(&row.dossier).unwrap_or_default();
            if let Some(first) = dossier_seen.insert((row.item_id, body), i) {
                p.push(
                    &path,
                    format!(
                        "is the same dossier for the same item as dossiers[{first}]; the server \
                         would take it for a re-submit and not write it again"
                    ),
                );
            }
            docket.dossiers.push(row);
        }
    }

    // Keyed as the server keys a re-submit: the ruling claim's content
    // (`Ruling on <item_id>: <choice>. <note>`), so `choice "a. b", note "c"`
    // and `choice "a", note "b. c"` on one item collide here as they would there.
    let mut ruling_seen: HashMap<(Uuid, String), usize> = HashMap::new();
    for (i, v) in rulings.iter().enumerate() {
        let path = format!("rulings[{i}]");
        if let Some(row) = validate_ruling(&mut p, v, &path) {
            let key = (row.item_id, format!("{}. {}", row.choice, row.note));
            if let Some(first) = ruling_seen.insert(key, i) {
                p.push(
                    &path,
                    format!(
                        "has the same ruling content (item, choice and note) as \
                         rulings[{first}]; the server would take it for a re-submit and drop it"
                    ),
                );
            }
            docket.rulings.push(row);
        }
    }

    if p.0.is_empty() {
        Ok(docket)
    } else {
        Err(p.0)
    }
}

// ── Writing ─────────────────────────────────────────────────────────────────

#[derive(Serialize)]
struct DossierPut<'a> {
    group_id: Uuid,
    dossier: &'a DossierBody,
}

#[derive(Serialize)]
struct RulingPost<'a> {
    group_id: Uuid,
    choice: &'a str,
    note: &'a str,
    ruled_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    option_label: Option<&'a str>,
    #[serde(skip_serializing_if = "<[Uuid]>::is_empty")]
    legacy_claim_ids: &'a [Uuid],
}

impl<'a> RulingPost<'a> {
    /// The POST body for `row`, owned by `group_id`, with its historical
    /// `ruled_at`.
    fn of(group_id: Uuid, row: &'a RulingRow) -> Self {
        Self {
            group_id,
            choice: &row.choice,
            note: &row.note,
            ruled_at: row.ruled_at.to_rfc3339_opts(SecondsFormat::AutoSi, true),
            option_label: row.option_label.as_deref(),
            legacy_claim_ids: &row.legacy_claim_ids,
        }
    }
}

/// The one field of either write's 200/201 body this command reads.
#[derive(Deserialize)]
struct WriteAck {
    was_created: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Created,
    Unchanged,
    /// A 4xx other than 401 (and 429), with the body's `error` code when it is
    /// a short identifier. A 403 is one of these: it can refuse one item only.
    Refused(u16, Option<String>),
    /// 401: the token is refused; the run stops.
    Unauthorized(u16),
    /// Transport error, 5xx or 429 after every attempt, or a success body
    /// without `was_created`.
    Failed(String),
}

#[derive(Debug, Default)]
struct Tally {
    created: usize,
    unchanged: usize,
    refused: BTreeMap<u16, usize>,
    failed: BTreeMap<String, usize>,
    not_attempted: usize,
}

impl Tally {
    fn record(&mut self, outcome: &Outcome) {
        match outcome {
            Outcome::Created => self.created += 1,
            Outcome::Unchanged => self.unchanged += 1,
            Outcome::Refused(s, _) | Outcome::Unauthorized(s) => {
                *self.refused.entry(*s).or_default() += 1;
            }
            Outcome::Failed(why) => *self.failed.entry(why.clone()).or_default() += 1,
        }
    }

    fn clean(&self) -> bool {
        self.refused.is_empty() && self.failed.is_empty() && self.not_attempted == 0
    }

    fn line(&self, what: &str) -> String {
        let refused: usize = self.refused.values().sum();
        let failed: usize = self.failed.values().sum();
        let by = |m: Vec<String>| {
            if m.is_empty() {
                String::new()
            } else {
                format!(" ({})", m.join(", "))
            }
        };
        format!(
            "{what}: {} created, {} unchanged, {refused} refused{}, {failed} failed{}, {} not attempted",
            self.created,
            self.unchanged,
            by(self.refused.iter().map(|(s, n)| format!("{s}: {n}")).collect()),
            by(self.failed.iter().map(|(s, n)| format!("{s}: {n}")).collect()),
            self.not_attempted,
        )
    }
}

/// The `error` code of a refusal body, only when it is a short identifier
/// (a `message` can quote what was sent, so it is never read).
fn error_code(body: &str) -> Option<String> {
    let v: Value = serde_json::from_str(body).ok()?;
    let code = v.get("error")?.as_str()?;
    let ok = !code.is_empty()
        && code.len() <= 64
        && code.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    ok.then(|| code.to_string())
}

/// The wait a 429/503 asks for in its `Retry-After` header, in whole seconds
/// (the form the server's rate limiter sends), capped at [`RETRY_AFTER_MAX`].
fn retry_after(resp: &reqwest::Response) -> Option<Duration> {
    let secs: u64 = resp
        .headers()
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()?;
    Some(Duration::from_secs(secs).min(RETRY_AFTER_MAX))
}

/// Sends one request, retrying a transport error, a 429 or a 5xx; a
/// `Retry-After` on the refused attempt lengthens the wait before the next.
/// `Ok((status, body))` for any other answer; `Err` names the last failure's
/// class (never its text) once every attempt failed.
async fn exchange(
    build: impl Fn() -> reqwest::RequestBuilder,
) -> Result<(StatusCode, String), String> {
    let mut last = String::new();
    let mut asked: Option<Duration> = None;
    for attempt in 1..=ATTEMPTS {
        if attempt > 1 {
            let backoff = Duration::from_millis(250 * u64::from(attempt - 1));
            tokio::time::sleep(asked.take().map_or(backoff, |a| a.max(backoff))).await;
        }
        let resp = match build().send().await {
            Ok(r) => r,
            Err(e) => {
                // The error's class only: its Display can carry the URL, never
                // the token (a header), but there is no need for more.
                last = if e.is_timeout() {
                    "timeout".to_string()
                } else if e.is_connect() {
                    "connect error".to_string()
                } else {
                    "transport error".to_string()
                };
                continue;
            }
        };
        let status = resp.status();
        if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
            last = status.as_u16().to_string();
            asked = retry_after(&resp);
            continue;
        }
        return Ok((status, resp.text().await.unwrap_or_default()));
    }
    Err(last)
}

/// Sends one write (see [`exchange`]) and classifies its answer.
async fn send(build: impl Fn() -> reqwest::RequestBuilder) -> Outcome {
    let (status, body) = match exchange(build).await {
        Ok(answer) => answer,
        Err(last) => return Outcome::Failed(last),
    };
    if status.is_success() {
        return match serde_json::from_str::<WriteAck>(&body) {
            Ok(WriteAck { was_created: true }) => Outcome::Created,
            Ok(WriteAck { was_created: false }) => Outcome::Unchanged,
            Err(_) => Outcome::Failed(format!("{} without was_created", status.as_u16())),
        };
    }
    if status == StatusCode::UNAUTHORIZED {
        return Outcome::Unauthorized(status.as_u16());
    }
    Outcome::Refused(status.as_u16(), error_code(&body))
}

fn report(what: &str, index: usize, item_id: Uuid, outcome: &Outcome) {
    match outcome {
        Outcome::Created | Outcome::Unchanged => {}
        Outcome::Refused(s, code) => {
            let code = code
                .as_deref()
                .map(|c| format!(" ({c})"))
                .unwrap_or_default();
            eprintln!("{what}[{index}] item {item_id}: refused {s}{code}");
        }
        Outcome::Unauthorized(s) => {
            eprintln!(
                "{what}[{index}] item {item_id}: refused {s}; the token is not accepted, so \
                 the run stops here"
            );
        }
        Outcome::Failed(why) => eprintln!("{what}[{index}] item {item_id}: failed ({why})"),
    }
}

/// Reads the bearer token: `--token-file`, else `EPIGRAPH_TOKEN`. No message
/// carries the token.
fn read_token(token_file: Option<&Path>) -> Result<HeaderValue, String> {
    let raw = match token_file {
        Some(path) => std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read --token-file {}: {}", path.display(), e.kind()))?,
        None => std::env::var("EPIGRAPH_TOKEN").map_err(|_| {
            "no token: pass --token-file <path> or set EPIGRAPH_TOKEN (run with your own \
             operator token)"
                .to_string()
        })?,
    };
    bearer(&raw)
}

/// The `Authorization` value for a token as read from a file or the
/// environment: trimmed, and without a leading `Bearer ` the file may already
/// carry (else it would be sent as `Bearer Bearer ...`). No message carries the
/// token.
fn bearer(raw: &str) -> Result<HeaderValue, String> {
    let mut token = raw.trim();
    if token
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("bearer"))
    {
        let rest = &token[6..];
        if rest.is_empty() || rest.starts_with(char::is_whitespace) {
            token = rest.trim_start();
        }
    }
    if token.is_empty() {
        return Err("the token is empty".to_string());
    }
    let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| "the token is not a valid HTTP header value".to_string())?;
    value.set_sensitive(true);
    Ok(value)
}

struct Summary {
    dossiers: Tally,
    rulings: Tally,
}

/// Consecutive 403s, by distinct item: one item private to a group the caller
/// only reads refuses its own rows, while a group the caller cannot write to
/// refuses every item.
struct ForbiddenStreak {
    /// Distinct items at which the run stops; 0 never stops.
    max: usize,
    items: HashSet<Uuid>,
}

impl ForbiddenStreak {
    /// Records one row's outcome; true when the streak reached `max`.
    fn stop_after(&mut self, item_id: Uuid, outcome: &Outcome) -> bool {
        if matches!(outcome, Outcome::Refused(403, _)) {
            self.items.insert(item_id);
            self.max > 0 && self.items.len() >= self.max
        } else {
            self.items.clear();
            false
        }
    }

    fn report(&self) {
        eprintln!(
            "rows on {} distinct items in a row were refused 403: check that --group-id is \
             a team group your token writes to; the run stops here (--max-403-streak 0 \
             never stops)",
            self.items.len()
        );
    }
}

/// Writes the validated docket: every dossier first, then every ruling, each
/// list capped at `limit`. Stops at a 401, or at a streak of 403s on
/// `max_403_streak` distinct items.
async fn import(
    client: &reqwest::Client,
    api_url: &str,
    group_id: Uuid,
    docket: &Docket,
    limit: Option<usize>,
    max_403_streak: usize,
) -> Summary {
    let base = format!("{}/api/v1/rulings/docket", api_url.trim_end_matches('/'));
    let cap = |n: usize| limit.map_or(n, |l| l.min(n));
    let mut dossiers = Tally::default();
    let mut rulings = Tally::default();
    let n_dossiers = cap(docket.dossiers.len());
    let n_rulings = cap(docket.rulings.len());
    let mut streak = ForbiddenStreak {
        max: max_403_streak,
        items: HashSet::new(),
    };

    for (i, row) in docket.dossiers.iter().take(n_dossiers).enumerate() {
        let url = format!("{base}/{}/dossier", row.item_id);
        let body = DossierPut {
            group_id,
            dossier: &row.dossier,
        };
        let outcome = send(|| client.put(&url).json(&body)).await;
        report("dossiers", i, row.item_id, &outcome);
        dossiers.record(&outcome);
        let stop = streak.stop_after(row.item_id, &outcome);
        if stop {
            streak.report();
        }
        if stop || matches!(outcome, Outcome::Unauthorized(_)) {
            dossiers.not_attempted = n_dossiers - i - 1;
            rulings.not_attempted = n_rulings;
            return Summary { dossiers, rulings };
        }
    }

    for (i, row) in docket.rulings.iter().take(n_rulings).enumerate() {
        let url = format!("{base}/{}/ruling", row.item_id);
        let body = RulingPost::of(group_id, row);
        let outcome = send(|| client.post(&url).json(&body)).await;
        report("rulings", i, row.item_id, &outcome);
        rulings.record(&outcome);
        let stop = streak.stop_after(row.item_id, &outcome);
        if stop {
            streak.report();
        }
        if stop || matches!(outcome, Outcome::Unauthorized(_)) {
            rulings.not_attempted = n_rulings - i - 1;
            break;
        }
    }
    Summary { dossiers, rulings }
}

// ── --check-items ───────────────────────────────────────────────────────────

/// The parts of `GET /api/v1/rulings/docket/:item_id` the check reads.
#[derive(Deserialize)]
struct ItemDetail {
    #[serde(default)]
    dossiers: Vec<DossierEntryRead>,
    #[serde(default)]
    rulings: Vec<RulingRead>,
}

#[derive(Deserialize)]
struct DossierEntryRead {
    dossier: Value,
}

#[derive(Deserialize)]
struct RulingRead {
    choice: String,
    #[serde(default)]
    note: String,
    author_agent_id: Uuid,
    owner_group_id: Uuid,
    ruled_at: String,
    is_current: bool,
}

/// The parts of `GET /api/v1/agents/me` the check reads.
#[derive(Deserialize)]
struct WhoAmI {
    agent_id: Uuid,
}

/// What the server holds for one item, as the token reads it.
enum ItemState {
    /// A readable, current docket item: its dossiers (each stored dossier
    /// without its `item_id`, as a PUT body's dossier) and its rulings.
    Docket {
        dossiers: Vec<Value>,
        rulings: Vec<RulingRead>,
    },
    /// Neither the docket read nor the claim read finds it: a write is
    /// refused 404.
    Unreadable,
    /// The claim reads, but the docket does not list it: a write is refused
    /// 400.
    NotDocket,
    /// A read was answered 401: the token is refused.
    Unauthorized,
    /// The check could not tell (transport, 5xx after retries, another
    /// status, an answer that does not parse).
    Failed(String),
}

/// Reads one item: the docket detail, and on a 404 the claim itself, which
/// tells an unreadable item (404 both) from a claim that is not a docket item.
async fn item_state(client: &reqwest::Client, api_url: &str, item_id: Uuid) -> ItemState {
    let api = api_url.trim_end_matches('/');
    let docket = format!("{api}/api/v1/rulings/docket/{item_id}");
    match exchange(|| client.get(&docket)).await {
        Err(why) => ItemState::Failed(why),
        Ok((status, body)) if status.is_success() => {
            let Ok(detail) = serde_json::from_str::<ItemDetail>(&body) else {
                return ItemState::Failed(format!("{} does not parse", status.as_u16()));
            };
            ItemState::Docket {
                dossiers: detail
                    .dossiers
                    .into_iter()
                    .map(|d| {
                        let mut dossier = d.dossier;
                        if let Some(map) = dossier.as_object_mut() {
                            map.remove("item_id");
                        }
                        dossier
                    })
                    .collect(),
                rulings: detail.rulings,
            }
        }
        Ok((StatusCode::UNAUTHORIZED, _)) => ItemState::Unauthorized,
        Ok((StatusCode::NOT_FOUND, _)) => {
            let claim = format!("{api}/api/v1/claims/{item_id}");
            match exchange(|| client.get(&claim)).await {
                Ok((StatusCode::NOT_FOUND, _)) => ItemState::Unreadable,
                Ok((StatusCode::UNAUTHORIZED, _)) => ItemState::Unauthorized,
                Ok((status, _)) if status.is_success() => ItemState::NotDocket,
                Ok((status, _)) => ItemState::Failed(status.as_u16().to_string()),
                Err(why) => ItemState::Failed(why),
            }
        }
        Ok((status, _)) => ItemState::Failed(status.as_u16().to_string()),
    }
}

/// What a run would meet for one row.
#[derive(Debug, PartialEq, Eq)]
enum RowCheck {
    /// Nothing for this row on the server yet, and nothing else either.
    New,
    /// The server holds this exact row: a run answers it unchanged.
    Present,
    /// The item holds this many OTHER dossiers or rulings.
    OntoOthers(usize),
    /// The item holds this ruling's choice and note, but only under another
    /// author: a re-submit matches on (content, author), so a run would write
    /// a second copy under this token. Counted as onto another ruling.
    OtherAuthor,
    /// A run would be refused with this status.
    Refused(u16, &'static str),
    /// The check could not tell.
    Failed(String),
}

/// A row against its item's state; `present` says whether the server holds
/// this exact row, `others` how many others it holds.
fn row_check(state: &ItemState, present: impl Fn(&ItemState) -> (bool, usize)) -> RowCheck {
    match state {
        ItemState::Unreadable => RowCheck::Refused(404, "not readable with this token"),
        ItemState::NotDocket => RowCheck::Refused(400, "not a current docket item"),
        ItemState::Failed(why) => RowCheck::Failed(why.clone()),
        ItemState::Unauthorized => RowCheck::Failed("401".to_string()),
        ItemState::Docket { .. } => match present(state) {
            (true, _) => RowCheck::Present,
            (false, 0) => RowCheck::New,
            (false, n) => RowCheck::OntoOthers(n),
        },
    }
}

fn dossier_check(state: &ItemState, row: &DossierRow) -> RowCheck {
    let mine = serde_json::to_value(&row.dossier).unwrap_or(Value::Null);
    row_check(state, |s| match s {
        ItemState::Docket { dossiers, .. } => (dossiers.contains(&mine), dossiers.len()),
        _ => (false, 0),
    })
}

/// One ruling row against its item, as the server would decide a re-submit
/// by `me` for `group_id`: a stored ruling with the row's choice and note
/// matches only when `me` wrote it (dedup is on content and author), and is
/// answered unchanged only when `group_id` owns it (else 409) and it is the
/// item's current ruling or carries the row's own `ruled_at` (else 409: a
/// later ruling supersedes it).
fn ruling_check(state: &ItemState, row: &RulingRow, me: Uuid, group_id: Uuid) -> RowCheck {
    let ItemState::Docket { rulings, .. } = state else {
        return row_check(state, |_| (false, 0));
    };
    let same_text = |r: &&RulingRead| r.choice == row.choice && r.note == row.note;
    let Some(mine) = rulings
        .iter()
        .filter(same_text)
        .find(|r| r.author_agent_id == me)
    else {
        return if rulings.iter().any(|r| same_text(&r)) {
            RowCheck::OtherAuthor
        } else {
            row_check(state, |_| (false, rulings.len()))
        };
    };
    if mine.owner_group_id != group_id {
        return RowCheck::Refused(409, "this ruling is already recorded under another group");
    }
    let same_instant =
        DateTime::parse_from_rfc3339(&mine.ruled_at).is_ok_and(|stored| stored == row.ruled_at);
    if !mine.is_current && !same_instant {
        return RowCheck::Refused(
            409,
            "this ruling is already recorded and a later ruling supersedes it",
        );
    }
    RowCheck::Present
}

/// Counts of one row kind's checks.
#[derive(Default)]
struct CheckTally {
    new: usize,
    present: usize,
    onto_others: usize,
    refused: usize,
    failed: usize,
}

impl CheckTally {
    fn record(&mut self, check: &RowCheck) {
        match check {
            RowCheck::New => self.new += 1,
            RowCheck::Present => self.present += 1,
            RowCheck::OntoOthers(_) | RowCheck::OtherAuthor => self.onto_others += 1,
            RowCheck::Refused(..) => self.refused += 1,
            RowCheck::Failed(_) => self.failed += 1,
        }
    }

    fn clean(&self) -> bool {
        self.onto_others == 0 && self.refused == 0 && self.failed == 0
    }

    fn line(&self, what: &str, other: &str) -> String {
        format!(
            "{what}: {} new, {} already present, {} onto another {other}, {} would be refused, \
             {} failed",
            self.new, self.present, self.onto_others, self.refused, self.failed
        )
    }
}

/// One flagged row on stderr: its kind, index and item, never its text.
fn report_check(what: &str, index: usize, item_id: Uuid, check: &RowCheck, other: &str) {
    match check {
        RowCheck::New | RowCheck::Present => {}
        RowCheck::OntoOthers(n) => {
            let consequence = if what == "dossiers" {
                "a run would write this row as its newest"
            } else {
                "a run would add one"
            };
            eprintln!(
                "{what}[{index}] item {item_id}: the item already holds {n} other {other}(s); \
                 {consequence}"
            );
        }
        RowCheck::OtherAuthor => {
            eprintln!(
                "{what}[{index}] item {item_id}: the item holds this {other} under another \
                 author; a run with this token would write a second copy"
            );
        }
        RowCheck::Refused(status, why) => {
            eprintln!("{what}[{index}] item {item_id}: a run would be refused {status} ({why})");
        }
        RowCheck::Failed(why) => {
            eprintln!("{what}[{index}] item {item_id}: check failed ({why})");
        }
    }
}

/// `--check-items`: reads each distinct item of the first `limit` dossiers
/// and rulings once, in file order, and reports what a run would meet. Writes
/// nothing. True when every row is new or already present.
async fn check_items(
    client: &reqwest::Client,
    api_url: &str,
    group_id: Uuid,
    docket: &Docket,
    limit: Option<usize>,
) -> bool {
    // Whose rulings a run would match: a re-submit dedups on (content,
    // author), so a stored ruling counts as this row only when the token's
    // agent wrote it.
    let whoami = format!("{}/api/v1/agents/me", api_url.trim_end_matches('/'));
    let me = match exchange(|| client.get(&whoami)).await {
        Ok((status, body)) if status.is_success() => match serde_json::from_str::<WhoAmI>(&body) {
            Ok(w) => w.agent_id,
            Err(_) => {
                eprintln!(
                    "agents/me: {} does not parse; the check stops here",
                    status.as_u16()
                );
                println!("check-items: nothing was written");
                return false;
            }
        },
        Ok((StatusCode::UNAUTHORIZED, _)) => {
            eprintln!("agents/me: refused 401; the token is not accepted, so the check stops here");
            println!("check-items: nothing was written");
            return false;
        }
        Ok((status, _)) => {
            eprintln!(
                "agents/me: answered {}; the token's agent is unknown, so the check stops here",
                status.as_u16()
            );
            println!("check-items: nothing was written");
            return false;
        }
        Err(why) => {
            eprintln!("agents/me: check failed ({why}); the check stops here");
            println!("check-items: nothing was written");
            return false;
        }
    };

    let cap = |n: usize| limit.map_or(n, |l| l.min(n));
    let dossier_rows = &docket.dossiers[..cap(docket.dossiers.len())];
    let ruling_rows = &docket.rulings[..cap(docket.rulings.len())];
    let mut order: Vec<Uuid> = Vec::new();
    for id in dossier_rows
        .iter()
        .map(|r| r.item_id)
        .chain(ruling_rows.iter().map(|r| r.item_id))
    {
        if !order.contains(&id) {
            order.push(id);
        }
    }

    let mut states: HashMap<Uuid, ItemState> = HashMap::new();
    let (mut on_docket, mut unreadable, mut not_docket, mut failed) = (0, 0, 0, 0);
    for id in &order {
        let state = item_state(client, api_url, *id).await;
        match &state {
            ItemState::Docket { .. } => on_docket += 1,
            ItemState::Unreadable => unreadable += 1,
            ItemState::NotDocket => not_docket += 1,
            ItemState::Failed(_) => failed += 1,
            ItemState::Unauthorized => {
                eprintln!(
                    "item {id}: refused 401; the token is not accepted, so the check stops here"
                );
                println!("check-items: nothing was written");
                return false;
            }
        }
        states.insert(*id, state);
    }

    let mut dossiers = CheckTally::default();
    for (i, row) in dossier_rows.iter().enumerate() {
        let check = dossier_check(&states[&row.item_id], row);
        report_check("dossiers", i, row.item_id, &check, "dossier");
        dossiers.record(&check);
    }
    let mut rulings = CheckTally::default();
    for (i, row) in ruling_rows.iter().enumerate() {
        let check = ruling_check(&states[&row.item_id], row, me, group_id);
        report_check("rulings", i, row.item_id, &check, "ruling");
        rulings.record(&check);
    }

    println!(
        "items: {} checked, {on_docket} docket items, {unreadable} unreadable, {not_docket} not \
         docket items, {failed} failed",
        order.len()
    );
    println!("{}", dossiers.line("dossiers", "dossier"));
    println!("{}", rulings.line("rulings", "ruling"));
    println!("check-items: nothing was written");
    dossiers.clean() && rulings.clean()
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();

    let bytes = match std::fs::read(&args.file) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read --file {}: {}", args.file.display(), e.kind());
            return ExitCode::from(2);
        }
    };
    let docket = match validate(&bytes) {
        Ok(d) => d,
        Err(problems) => {
            for problem in &problems {
                eprintln!("invalid: {problem}");
            }
            eprintln!(
                "{} problem(s) in {}; nothing was written",
                problems.len(),
                args.file.display()
            );
            return ExitCode::from(2);
        }
    };

    let cap = |n: usize| args.limit.map_or(n, |l| l.min(n));
    if args.dry_run {
        println!(
            "valid: {} dossiers, {} rulings; a run would write {} dossiers then {} rulings \
             (dry run: nothing sent)",
            docket.dossiers.len(),
            docket.rulings.len(),
            cap(docket.dossiers.len()),
            cap(docket.rulings.len()),
        );
        return ExitCode::SUCCESS;
    }

    let auth = match read_token(args.token_file.as_deref()) {
        Ok(v) => v,
        Err(why) => {
            eprintln!("{why}; nothing was written");
            return ExitCode::from(2);
        }
    };
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, auth);
    let client = match reqwest::Client::builder()
        .default_headers(headers)
        .timeout(Duration::from_secs(60))
        .build()
    {
        Ok(c) => c,
        Err(_) => {
            eprintln!("cannot build the HTTP client; nothing was written");
            return ExitCode::from(2);
        }
    };

    if args.check_items {
        let clean = check_items(&client, &args.api_url, args.group_id, &docket, args.limit).await;
        return if clean {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        };
    }

    let summary = import(
        &client,
        &args.api_url,
        args.group_id,
        &docket,
        args.limit,
        args.max_403_streak,
    )
    .await;
    println!("{}", summary.dossiers.line("dossiers"));
    println!("{}", summary.rulings.line("rulings"));

    let attempted = |t: &Tally| -> usize {
        t.created
            + t.unchanged
            + t.refused.values().sum::<usize>()
            + t.failed.values().sum::<usize>()
    };
    let wrote_any = summary.dossiers.created
        + summary.dossiers.unchanged
        + summary.rulings.created
        + summary.rulings.unchanged
        > 0;
    let only_404 = [&summary.dossiers, &summary.rulings]
        .iter()
        .all(|t| t.failed.is_empty() && t.refused.keys().all(|s| *s == 404));
    if !wrote_any && only_404 && attempted(&summary.dossiers) + attempted(&summary.rulings) > 0 {
        eprintln!(
            "every write was answered 404: check --api-url, and that the server serves the \
             rulings write API"
        );
    }

    if summary.dossiers.clean() && summary.rulings.clean() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENTINEL: &str = "PRIVATE-TEXT-SENTINEL";

    fn dossier(item: &str) -> Value {
        serde_json::json!({
            "item_id": item,
            "question": format!("{SENTINEL} question"),
            "background": format!("{SENTINEL} background"),
            "options": [
                {"key": "a", "label": "L", "consequence": "C", "effort": "E", "follow_up": "F"},
                {"key": "b", "label": "L", "consequence": "C", "effort": "E", "follow_up": "F"}
            ],
            "recommendation": {"option_key": "a", "rationale": format!("{SENTINEL} why")},
            "cluster": null
        })
    }

    fn ruling(item: &str, choice: &str) -> Value {
        serde_json::json!({
            "item_id": item,
            "choice": choice,
            "note": format!("{SENTINEL} note"),
            "ruled_at": "2026-01-02T03:04:05Z"
        })
    }

    const A: &str = "00000000-0000-4000-8000-00000000000a";
    const B: &str = "00000000-0000-4000-8000-00000000000b";

    #[test]
    fn a_valid_file_parses_into_rows() {
        let file = serde_json::json!({
            "dossiers": [dossier(A)],
            "rulings": [ruling(A, "a"), ruling(B, "moot")]
        });
        let docket = validate(file.to_string().as_bytes()).expect("valid");
        assert_eq!(docket.dossiers.len(), 1);
        assert_eq!(docket.dossiers[0].dossier.options.len(), 2);
        assert_eq!(docket.rulings.len(), 2);
        assert_eq!(docket.rulings[1].choice, "moot");
    }

    /// Every bad row is reported, by index, in one pass, and no message
    /// quotes the file's text.
    #[test]
    fn every_bad_row_is_named_and_no_text_is_quoted() {
        let mut bad_question = dossier(B);
        bad_question["question"] = Value::from("  ");
        let mut bad_recommendation = dossier(A);
        bad_recommendation["recommendation"]["option_key"] = Value::from(SENTINEL);
        let mut bad_option = dossier(A);
        bad_option["options"][1]["key"] = Value::from("a");
        bad_option["options"][0][format!("{SENTINEL} as a key")] = Value::from(SENTINEL);
        let mut long_choice = ruling(A, "x");
        long_choice["choice"] = Value::from(format!("{SENTINEL}{}", "x".repeat(200)));
        let mut bad_time = ruling(A, "y");
        bad_time["ruled_at"] = Value::from(SENTINEL);
        let file = serde_json::json!({
            "dossiers": [
                dossier(A),
                {"item_id": SENTINEL, "question": 1, "background": SENTINEL,
                 "options": [], "recommendation": null, "cluster": null},
                bad_question,
                bad_recommendation,
                bad_option,
            ],
            "rulings": [
                ruling(A, "ok"),
                long_choice,
                bad_time,
                ruling(A, "ok"),
                {"item_id": A, "choice": "", "note": "x".repeat(NOTE_MAX_BYTES + 1)},
            ]
        });
        let problems = validate(file.to_string().as_bytes()).expect_err("invalid");
        let all = problems.join("\n");
        for path in [
            "dossiers[1].item_id: is not a UUID",
            "dossiers[1].question: expected a string, found a number",
            "dossiers[2].question: is empty",
            "dossiers[3].recommendation.option_key: names no option",
            "dossiers[4].options[0]: unknown field (a key that is not a short identifier)",
            "dossiers[4].options[1].key: repeats the key of options[0]",
            "rulings[1].choice: must be 1..=200",
            "rulings[2].ruled_at: is not an RFC 3339",
            "rulings[3]: has the same ruling content (item, choice and note) as rulings[0]",
            "rulings[4]: missing field `ruled_at`",
            "rulings[4].choice: must be 1..=200",
            "rulings[4].note: is 20001 bytes",
        ] {
            assert!(all.contains(path), "missing problem {path:?}");
        }
        assert!(!all.contains(SENTINEL), "a problem quotes the file's text");
        assert!(
            !problems
                .iter()
                .any(|p| p.starts_with("dossiers[0]") || p.starts_with("rulings[0]")),
            "a valid row was flagged"
        );
    }

    #[test]
    fn a_token_already_prefixed_with_bearer_is_sent_once_prefixed() {
        for raw in [
            "tok-1\n",
            "Bearer tok-1\n",
            "  bearer   tok-1 ",
            "BEARER tok-1",
        ] {
            let v = bearer(raw).expect("a usable token");
            assert_eq!(v.to_str().expect("ascii"), "Bearer tok-1", "from {raw:?}");
            assert!(v.is_sensitive());
        }
        for raw in ["", " \n", "Bearer ", "bearer   "] {
            assert_eq!(bearer(raw).expect_err("empty"), "the token is empty");
        }
        // A token that merely starts with the letters is not stripped.
        assert_eq!(
            bearer("bearertok").expect("token").to_str().expect("ascii"),
            "Bearer bearertok"
        );
    }

    #[test]
    fn rulings_whose_content_strings_collide_are_refused() {
        // Different (choice, note) pairs, one content string: `x. y. z`.
        let mut first = ruling(A, "x. y");
        first["note"] = Value::from("z");
        let mut second = ruling(A, "x");
        second["note"] = Value::from("y. z");
        // Same pair on another item: a different content string, accepted.
        let mut other_item = ruling(B, "x");
        other_item["note"] = Value::from("y. z");
        let file = serde_json::json!({
            "dossiers": [],
            "rulings": [first, second, other_item],
        });
        let problems = validate(file.to_string().as_bytes()).expect_err("invalid");
        assert_eq!(problems.len(), 1, "only rulings[1] collides");
        assert!(problems[0].starts_with(
            "rulings[1]: has the same ruling content (item, choice and note) as rulings[0]"
        ));
    }

    /// Several dossiers for one item are its history: they are kept, in
    /// file order. The same dossier twice for one item is refused (the
    /// server would answer the second as a re-submit of the first and keep
    /// its order), even with another item's dossier between them.
    #[test]
    fn history_rows_for_one_item_are_kept_in_file_order_and_an_exact_repeat_is_refused() {
        let mut newer = dossier(A);
        newer["question"] = Value::from(format!("{SENTINEL} newer question"));
        let file = serde_json::json!({"dossiers": [dossier(A), newer, dossier(B)], "rulings": []});
        let docket = validate(file.to_string().as_bytes()).expect("history is valid");
        let order: Vec<(Uuid, &str)> = docket
            .dossiers
            .iter()
            .map(|d| (d.item_id, d.dossier.question.as_str()))
            .collect();
        let a = Uuid::parse_str(A).unwrap();
        assert_eq!(order[0], (a, format!("{SENTINEL} question").as_str()));
        assert_eq!(order[1], (a, format!("{SENTINEL} newer question").as_str()));
        assert_eq!(docket.dossiers.len(), 3);

        let file =
            serde_json::json!({"dossiers": [dossier(A), dossier(B), dossier(A)], "rulings": []});
        let problems = validate(file.to_string().as_bytes()).expect_err("an exact repeat");
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0]
            .starts_with("dossiers[2]: is the same dossier for the same item as dossiers[0]"));
        assert!(!problems[0].contains(SENTINEL));

        let broken = format!("{{\"dossiers\": [\"{SENTINEL}\" ");
        let problems = validate(broken.as_bytes()).expect_err("invalid");
        assert_eq!(problems.len(), 1);
        assert!(problems[0].starts_with("file: not valid JSON"));
        assert!(!problems[0].contains(SENTINEL));
    }

    fn with_context(item: &str) -> Value {
        let mut d = dossier(item);
        d["stakes"] = Value::from(format!("{SENTINEL} stakes"));
        d["context"] = serde_json::json!([
            {"kind": "graph", "ref": format!("{SENTINEL} ref"), "title": format!("{SENTINEL} t"),
             "excerpt": format!("{SENTINEL} e"), "why": format!("{SENTINEL} w"),
             "claim_id": B},
            {"kind": "arch_review", "ref": "r", "title": "t", "claim_id": null},
            {"kind": "code", "ref": "r", "title": "t", "excerpt": "", "why": ""}
        ]);
        d
    }

    /// Stakes and context are carried to the PUT body: an entry's missing or
    /// null excerpt / why is sent blank, a null claim_id is left out.
    #[test]
    fn stakes_and_context_are_carried_to_the_put_body() {
        let file = serde_json::json!({"dossiers": [with_context(A)], "rulings": []});
        let docket = validate(file.to_string().as_bytes()).expect("valid");
        let body = serde_json::to_value(&docket.dossiers[0].dossier).expect("serialize");
        assert_eq!(body["stakes"], format!("{SENTINEL} stakes"));
        assert_eq!(
            body["context"],
            serde_json::json!([
                {"kind": "graph", "ref": format!("{SENTINEL} ref"), "title": format!("{SENTINEL} t"),
                 "excerpt": format!("{SENTINEL} e"), "why": format!("{SENTINEL} w"),
                 "claim_id": B},
                {"kind": "arch_review", "ref": "r", "title": "t", "excerpt": "", "why": ""},
                {"kind": "code", "ref": "r", "title": "t", "excerpt": "", "why": ""}
            ])
        );
        // A blank stakes and an empty context are no stakes and no context.
        let mut blank = dossier(A);
        blank["stakes"] = Value::from("  ");
        blank["context"] = serde_json::json!([]);
        let file = serde_json::json!({"dossiers": [blank], "rulings": []});
        let docket = validate(file.to_string().as_bytes()).expect("valid");
        let body = serde_json::to_value(&docket.dossiers[0].dossier).expect("serialize");
        assert!(
            body.get("stakes").is_none() && body.get("context").is_none(),
            "{body}"
        );
    }

    /// The caps admit the largest import data measured (500 characters of
    /// stakes, 16 entries, a 1,000-character excerpt, 256-character ref /
    /// title / why, a 2,500-character background) and each cap itself.
    #[test]
    fn the_caps_admit_the_measured_import_data() {
        for (stakes, entries, excerpt, field) in [
            (500, 16, 1_000, 256),
            (
                STAKES_MAX_CHARS,
                CONTEXT_MAX_ENTRIES,
                EXCERPT_MAX_CHARS,
                CONTEXT_FIELD_MAX_CHARS,
            ),
        ] {
            let mut d = dossier(A);
            d["background"] = Value::from("é".repeat(2_500));
            d["stakes"] = Value::from("é".repeat(stakes));
            let entry = serde_json::json!({
                "kind": "doc", "ref": "é".repeat(field), "title": "é".repeat(field),
                "excerpt": "é".repeat(excerpt), "why": "é".repeat(field)
            });
            d["context"] = Value::Array(vec![entry; entries]);
            let file = serde_json::json!({"dossiers": [d], "rulings": []});
            validate(file.to_string().as_bytes()).expect("within the caps");
        }
    }

    /// Every stakes and context problem is named by its path, and no message
    /// quotes the file's text.
    #[test]
    fn a_bad_stakes_or_context_is_named_and_no_text_is_quoted() {
        let mut long_stakes = dossier(A);
        long_stakes["stakes"] = Value::from(SENTINEL.repeat(1 + STAKES_MAX_CHARS / SENTINEL.len()));
        let mut many = dossier(A);
        let entry = serde_json::json!({"kind": "pr", "ref": "r", "title": "t"});
        many["context"] = Value::Array(vec![entry; CONTEXT_MAX_ENTRIES + 1]);
        let mut bad = dossier(B);
        bad["context"] = serde_json::json!([
            {"kind": SENTINEL, "ref": "r", "title": "t"},
            {"kind": "doc", "ref": " ", "title": "t"},
            {"kind": "doc", "ref": "r", "title": "t", "excerpt": SENTINEL.repeat(200)},
            {"kind": "doc", "ref": "r", "title": "t", "claim_id": SENTINEL},
            {"kind": "doc", "ref": "r", "title": "t", "url": SENTINEL},
            {"kind": "doc", "title": "t"},
            SENTINEL
        ]);
        let mut not_array = dossier(B);
        not_array["context"] = Value::from(SENTINEL);
        let file = serde_json::json!({
            "dossiers": [long_stakes, many, bad, not_array],
            "rulings": []
        });
        let problems = validate(file.to_string().as_bytes()).expect_err("invalid");
        for path in [
            "dossiers[0].stakes: has ",
            "dossiers[1].context: has 21 entries; the limit is 20",
            "dossiers[2].context[0].kind: must be one of graph, code, doc, pr, arch_review",
            "dossiers[2].context[1].ref: is empty",
            "dossiers[2].context[2].excerpt: has ",
            "dossiers[2].context[3].claim_id: is not a UUID",
            "dossiers[2].context[4]: unknown field `url`",
            "dossiers[2].context[5]: missing field `ref`",
            "dossiers[2].context[6]: expected an object, found a string",
            "dossiers[3].context: expected an array, found a string",
        ] {
            assert!(
                problems.iter().any(|p| p.starts_with(path)),
                "missing {path}: {problems:?}"
            );
        }
        for p in &problems {
            assert!(!p.contains(SENTINEL), "a problem quotes the file: {p}");
        }
    }

    /// A ruling row's optional `option_label` and `legacy_claim_ids` reach
    /// the POST body; a row without them sends exactly the keys it always did.
    #[test]
    fn a_rulings_option_label_and_legacy_ids_reach_the_post_body() {
        let mut labelled = ruling(A, "a");
        labelled["option_label"] = Value::from(format!("{SENTINEL} label"));
        labelled["legacy_claim_ids"] = serde_json::json!([B]);
        let file = serde_json::json!({"dossiers": [], "rulings": [labelled, ruling(B, "b")]});
        let docket = validate(file.to_string().as_bytes()).expect("valid");
        let group = Uuid::nil();
        let body = |row: &RulingRow| serde_json::to_value(RulingPost::of(group, row)).unwrap();
        let with = body(&docket.rulings[0]);
        assert_eq!(with["option_label"], format!("{SENTINEL} label"));
        assert_eq!(with["legacy_claim_ids"], serde_json::json!([B]));
        let without = body(&docket.rulings[1]);
        let keys: Vec<&str> = without
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["choice", "group_id", "note", "ruled_at"]);
    }

    /// A bad `option_label` or `legacy_claim_ids` is named by row and field,
    /// and no message quotes the file's text.
    #[test]
    fn a_bad_option_label_or_legacy_id_is_named_and_no_text_is_quoted() {
        let mut long_label = ruling(A, "a");
        long_label["option_label"] =
            Value::from(SENTINEL.repeat(1 + OPTION_LABEL_MAX_CHARS / SENTINEL.len()));
        let mut not_uuid = ruling(A, "b");
        not_uuid["legacy_claim_ids"] = serde_json::json!([B, SENTINEL]);
        let mut twice = ruling(A, "c");
        twice["legacy_claim_ids"] = serde_json::json!([B, B]);
        let mut the_item = ruling(A, "d");
        the_item["legacy_claim_ids"] = serde_json::json!([A]);
        let mut too_many = ruling(A, "e");
        too_many["legacy_claim_ids"] = Value::Array(
            (0..=LEGACY_IDS_MAX)
                .map(|i| Value::from(format!("00000000-0000-4000-8000-{i:012}")))
                .collect(),
        );
        let mut not_array = ruling(A, "f");
        not_array["legacy_claim_ids"] = Value::from(SENTINEL);
        let mut label_not_string = ruling(A, "g");
        label_not_string["option_label"] = serde_json::json!([SENTINEL]);
        let file = serde_json::json!({
            "dossiers": [],
            "rulings": [long_label, not_uuid, twice, the_item, too_many, not_array,
                        label_not_string]
        });
        let problems = validate(file.to_string().as_bytes()).expect_err("invalid");
        for path in [
            "rulings[0].option_label: has ",
            "rulings[1].legacy_claim_ids[1]: is not a UUID",
            "rulings[2].legacy_claim_ids[1]: repeats",
            "rulings[3].legacy_claim_ids[0]: is the ruling's own item",
            "rulings[4].legacy_claim_ids: has 21 entries; the limit is 20",
            "rulings[5].legacy_claim_ids: expected an array, found a string",
            "rulings[6].option_label: expected a string, found an array",
        ] {
            assert!(
                problems.iter().any(|p| p.starts_with(path)),
                "missing {path}: {problems:?}"
            );
        }
        for p in &problems {
            assert!(!p.contains(SENTINEL), "a problem quotes the file: {p}");
        }
    }

    /// The PUT body is the dossier WITHOUT its item_id (the path carries it).
    #[test]
    fn the_dossier_body_has_no_item_id() {
        let file = serde_json::json!({"dossiers": [dossier(A)], "rulings": []});
        let docket = validate(file.to_string().as_bytes()).expect("valid");
        let group = Uuid::nil();
        let body = serde_json::to_value(DossierPut {
            group_id: group,
            dossier: &docket.dossiers[0].dossier,
        })
        .expect("serialize");
        let mut keys: Vec<&str> = body["dossier"]
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "background",
                "cluster",
                "options",
                "question",
                "recommendation"
            ]
        );
    }

    #[test]
    fn error_code_reads_only_a_short_identifier() {
        assert_eq!(
            error_code(r#"{"error":"ValidationError","message":"x"}"#).as_deref(),
            Some("ValidationError")
        );
        assert_eq!(error_code(r#"{"error":"has spaces in it"}"#), None);
        assert_eq!(error_code("not json"), None);
    }
}

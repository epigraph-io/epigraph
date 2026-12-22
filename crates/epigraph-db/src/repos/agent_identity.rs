//! Host-attested agent identity registration and prompt history (migration 161,
//! agent identity lineage design D3/D4).
//!
//! A snapshot is a set of NAMED PARTS (migration 459): the host chooses the
//! names, the key it files the prompt under (`context_key`) and what it says
//! about itself (`host_meta`); nothing here knows any of them.
//!
//! The database stores each prompt file as a zstd frame addressed by the BLAKE3
//! of its RAW bytes, and runs neither algorithm itself. This repository owns
//! both ends:
//!
//! * [`AgentIdentityRepository::register`] hashes and compresses each file and
//!   calls `epigraph_register_agent_identity`, which only the
//!   `epigraph_identity_attestor` role may execute. The connection's ROLE is
//!   the authorisation: the session principal is a variable any login can set,
//!   so it is never consulted. Before the call it decompresses each frame it
//!   is about to send and re-checks size and hash
//!   ([`AgentIdentityRepository::verify_snapshot_document`]). That is defence
//!   in depth, not a closed gap: `register` derives frame, hash and size from
//!   the same bytes, so on this path the check fails only on an encoder
//!   fault. It is public as the contract for a writer that builds its own
//!   document; a writer that calls the definer directly is not covered by it.
//!   It then reconciles the document with the frames ALREADY stored under
//!   its hashes ([`AgentIdentityRepository::reconcile_snapshot_document`],
//!   migration 424): a stored frame that does not decode to its key refuses
//!   the registration; one that does is the same text, and its bytes are
//!   re-sent, so the definer sees no conflict. A writer that skips this and
//!   sends a different frame under a stored hash keeps the stored frame, and
//!   the definer records the conflict as a security event.
//! * [`AgentIdentityRepository::prompt_history`] calls
//!   `epigraph_agent_prompt_history`, which reads the session principal
//!   (operator or admin, else `AID06`; a non-admin operator gets only the
//!   snapshots of groups it writes, migration 388, and the same holds for
//!   the page and file reads below), then decompresses every returned file
//!   and re-checks its hash. A stored blob that no longer matches its key is
//!   WITHHELD (named in [`PromptSnapshot::withheld_files`]), never returned as
//!   someone else's text; and since blobs are shared across agents, one bad
//!   blob withholds that one file, not every history that names it.
//! * [`AgentIdentityRepository::prompt_history_page`] and
//!   [`AgentIdentityRepository::prompt_history_blob`] split that read for a
//!   server. The first reads migration 268's content-free definer
//!   `epigraph_agent_prompt_history_meta` (161's gate and walk, hashes and
//!   metadata only, never `agent_prompt_blobs`), one keyset page at a time, so
//!   no file content is built or crosses the connection for a listing and a
//!   page is bounded in rows. The second fetches, decompresses and verifies
//!   the ONE file a readable snapshot in that history names, through
//!   migration 276's `epigraph_agent_prompt_history_blob` (161's gate, walk
//!   and readable mark), which fetches that one blob row and no other.

use std::borrow::Cow;
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::errors::DbError;

/// SQLSTATE: the parent named in a registration is not an LLM agent.
pub const PARENT_NOT_LLM_AGENT: &str = "AID03";
/// SQLSTATE: the identity is an existing agent with claims that was never
/// registered, so it is not an EpiClaw identity to adopt.
pub const NOT_ADOPTABLE: &str = "AID05";
/// SQLSTATE: the caller is neither the agent's operator nor an admin. Kept in
/// the refusal-code registry, which a route asks for it
/// (`refusal_codes::route_code`).
pub use crate::refusal_codes::PROMPT_HISTORY_REFUSED;
/// SQLSTATE: the child is linked to a different operator than its live parent's.
pub const OPERATOR_CONFLICT: &str = "AID07";
/// SQLSTATE: the identity already has a different active signing key.
/// Revoking a bound key is a maintenance act; the host then registers anew.
pub const SIGNING_KEY_CONFLICT: &str = "AID08";
/// SQLSTATE (migration 424): a document marked `frames_reconciled` sends a
/// frame other than the one stored under its hash (another writer stored it
/// after this one read); read the stored frames again.
pub const FRAME_CONFLICT: &str = "AID11";

/// zstd level for stored prompt files (D4). Files are small and written once
/// per identity change, so the slowest standard level costs nothing measurable.
const ZSTD_LEVEL: i32 = 19;

/// The largest raw file the table accepts (`agent_prompt_blobs_raw_size`). Also
/// the decompression bound, so a stored frame cannot expand past it.
pub const MAX_PROMPT_FILE_BYTES: usize = 8 * 1024 * 1024;

/// One prompt file at registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptFile {
    /// The file does not exist for this container.
    Absent,
    /// The file's raw bytes; stored compressed under the BLAKE3 of these bytes.
    Stored(Vec<u8>),
    /// The host refused to store the file (its capture-time scan found a secret
    /// in it). Recorded by name, with no content.
    Refused,
}

/// What the host attests before a container starts (D3).
#[derive(Debug, Clone)]
pub struct IdentityRegistration {
    /// The identity public key (the agent's `agents.public_key`).
    pub identity_pubkey: [u8; 32],
    /// The identity this group last registered, if any.
    pub parent_agent_id: Option<Uuid>,
    pub model: String,
    /// The identity prompt hash: 64 lowercase hex characters.
    pub prompt_hash: String,
    /// The key the host files this prompt under (opaque to the kernel).
    pub context_key: String,
    /// The tenancy group `context_key` belongs to, when the host knows it
    /// (migration 388). A non-admin operator reads a snapshot only if it
    /// writes this group, so a snapshot registered with `None` is readable
    /// by admins only.
    pub group_id: Option<Uuid>,
    /// The agent's signing public key: bound if it has no active one, a no-op
    /// if it is the bound one, refused [`SIGNING_KEY_CONFLICT`] otherwise.
    pub signing_pubkey: Option<[u8; 32]>,
    /// The prompt's parts, by the name the host gives each: a lowercase
    /// letter, then lowercase letters, digits and underscores, at most 63.
    pub parts: BTreeMap<String, PromptFile>,
    /// Which files actually reached the prompt (a JSON object).
    pub in_prompt: Value,
    /// What the host says about itself, e.g. its versions (a JSON object).
    pub host_meta: Value,
}

/// The outcome of [`AgentIdentityRepository::register`].
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct IdentityRegistered {
    pub agent_id: Uuid,
    pub agent_created: bool,
    pub succession_created: bool,
    pub snapshot_id: Uuid,
    pub snapshot_created: bool,
    pub signing_key_registered: bool,
    /// The agent's operator after the call (a link of any state), if any.
    pub operator_id: Option<Uuid>,
    /// True when THIS call recorded the agent's link to its parent's
    /// operator (live or not: see `link_live`).
    pub inherited: bool,
    /// True when the agent is live-linked after the call, i.e. can write.
    pub link_live: bool,
    /// Why nothing (or nothing live) was inherited: `no_parent`,
    /// `parent_unlinked`, `parent_link_retired`, `shared_identity` (an
    /// unlinked identity already running in another group: link it by hand),
    /// `link_refused` (the link body refused, e.g. a shared-signer
    /// fingerprint), `already_linked`, `child_link_retired` or
    /// `link_not_live`.
    pub inherit_reason: Option<String>,
}

/// One stored prompt file, decompressed and verified against its hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptBlob {
    /// BLAKE3 of `bytes`.
    pub blob_hash: [u8; 32],
    pub bytes: Vec<u8>,
}

impl PromptBlob {
    /// The file as text (lossy only if the file was not UTF-8).
    #[must_use]
    pub fn text(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.bytes)
    }
}

/// One prompt snapshot: what an agent ran in one group, and when.
#[derive(Debug, Clone)]
pub struct PromptSnapshot {
    pub id: Uuid,
    pub context_key: String,
    pub model: String,
    pub prompt_hash: String,
    /// The stored parts, by name (a withheld one is absent here).
    pub parts: BTreeMap<String, PromptBlob>,
    pub in_prompt: Value,
    /// Files the host refused to store, by name.
    pub blob_refused: Vec<String>,
    /// Files whose stored blob failed verification on this read (it did not
    /// decompress, exceeded the size bound, or no longer hashes to its key),
    /// by name. They are not in `parts`: a blob that is not what its key
    /// says is never returned.
    pub withheld_files: Vec<String>,
    /// The host's metadata at the FIRST start in this state: a snapshot is
    /// one per (agent, context, model, parts, `in_prompt`, refused files),
    /// and a later start that differs only in this bumps `last_seen` without
    /// recording it (design D4's key).
    pub host_meta: Value,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// One row of an agent's prompt history: an agent in its lineage and, when the
/// caller may read it, one of its snapshots.
#[derive(Debug, Clone)]
pub struct PromptHistoryEntry {
    pub agent_id: Uuid,
    /// `self`, `ancestor` or `descendant`.
    pub relation: String,
    /// 0 for the agent asked about, negative up the lineage, positive down it.
    pub depth: i32,
    /// False for a lineage member the caller does not operate: listed by id,
    /// with no snapshot.
    pub readable: bool,
    /// None when unreadable, or when the agent has no snapshot.
    pub snapshot: Option<PromptSnapshot>,
}

/// One prompt snapshot as the content-free index names it: every file by the
/// BLAKE3 of its raw bytes, none of its content.
#[derive(Debug, Clone)]
pub struct PromptSnapshotIndex {
    pub id: Uuid,
    pub context_key: String,
    pub model: String,
    pub prompt_hash: String,
    /// Each stored part's key, by part name.
    pub parts: BTreeMap<String, [u8; 32]>,
    pub in_prompt: Value,
    /// Files the host refused to store, by name.
    pub blob_refused: Vec<String>,
    /// As in [`PromptSnapshot`]: the FIRST start in this state.
    pub host_meta: Value,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// One row of [`AgentIdentityRepository::prompt_history_page`]: as
/// [`PromptHistoryEntry`], with the snapshot named by hash only.
#[derive(Debug, Clone)]
pub struct PromptHistoryIndexEntry {
    pub agent_id: Uuid,
    /// `self`, `ancestor` or `descendant`.
    pub relation: String,
    /// 0 for the agent asked about, negative up the lineage, positive down it.
    pub depth: i32,
    /// False for a lineage member the caller does not operate: listed by id,
    /// with no snapshot.
    pub readable: bool,
    /// None when unreadable, or when the agent has no snapshot.
    pub snapshot: Option<PromptSnapshotIndex>,
}

impl PromptHistoryIndexEntry {
    /// The page position just after this row: pass it back as the `after` of
    /// [`AgentIdentityRepository::prompt_history_page`] for the next page.
    #[must_use]
    pub fn cursor(&self) -> PromptHistoryCursor {
        PromptHistoryCursor {
            depth: self.depth,
            agent_id: self.agent_id,
            snapshot: self.snapshot.as_ref().map(|s| (s.first_seen, s.id)),
        }
    }
}

/// The largest page migration 268's definer returns (its `LEAST(p_limit,
/// 1000)`); a larger `limit` is clamped to it.
pub const PROMPT_HISTORY_PAGE_MAX: u32 = 1000;

/// A position in an agent's prompt history: the key of the last row of a page,
/// in migration 268's order `(abs(depth), depth, agent_id, first_seen,
/// snapshot_id)`. A row with no snapshot has no `snapshot` part.
///
/// A position only: every page re-runs the definer's gate and walk, so a
/// forged cursor reads nothing the caller could not read from the first page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromptHistoryCursor {
    pub depth: i32,
    pub agent_id: Uuid,
    /// The row's snapshot `(first_seen, id)`, if it has one.
    pub snapshot: Option<(DateTime<Utc>, Uuid)>,
}

impl PromptHistoryCursor {
    /// `depth_agent` or `depth_agent_firstseenmicros_snapshot`, uuids in
    /// simple (unhyphenated) form.
    #[must_use]
    pub fn encode(&self) -> String {
        let head = format!("{}_{}", self.depth, self.agent_id.simple());
        match self.snapshot {
            None => head,
            Some((at, id)) => format!("{head}_{}_{}", at.timestamp_micros(), id.simple()),
        }
    }

    /// The inverse of [`Self::encode`]; `None` for anything it did not write,
    /// including a position no row can have: a depth past the walk's 64
    /// generations (which would also overflow the definer's `abs()` at
    /// `i32::MIN`) or an instant outside years 1..=9999 (`timestamptz` rejects
    /// some instants chrono accepts).
    #[must_use]
    pub fn decode(raw: &str) -> Option<Self> {
        use chrono::Datelike;
        const MAX_DEPTH: u32 = 64;
        let parts: Vec<&str> = raw.split('_').collect();
        let (depth, agent) = match parts.as_slice() {
            [d, a] | [d, a, _, _] => (d.parse::<i32>().ok()?, Uuid::try_parse(a).ok()?),
            _ => return None,
        };
        if depth.unsigned_abs() > MAX_DEPTH {
            return None;
        }
        let snapshot = match parts.as_slice() {
            [_, _, at, id] => Some((
                DateTime::from_timestamp_micros(at.parse::<i64>().ok()?)
                    .filter(|t| (1..=9999).contains(&t.year()))?,
                Uuid::try_parse(id).ok()?,
            )),
            _ => None,
        };
        Some(Self {
            depth,
            agent_id: agent,
            snapshot,
        })
    }
}

/// One page of [`AgentIdentityRepository::prompt_history_page`].
#[derive(Debug, Clone)]
pub struct PromptHistoryPage {
    /// The page's rows, in the definer's order.
    pub rows: Vec<PromptHistoryIndexEntry>,
    /// The farthest ancestor depth of the WHOLE walk (0 when it found none),
    /// whatever page this is; `None` only for an empty page.
    pub lineage_min_depth: Option<i32>,
    /// The farthest descendant depth of the whole walk, likewise.
    pub lineage_max_depth: Option<i32>,
}

/// The outcome of [`AgentIdentityRepository::prompt_history_blob`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptBlobRead {
    /// No snapshot the caller may read in that history names the hash.
    NotNamed,
    /// The file, decompressed and re-hashed to its key.
    Verified(PromptBlob),
    /// A readable snapshot names it, but the stored blob failed verification
    /// (it did not decompress, exceeded the size bound, or no longer hashes to
    /// its key); the reason, for the log. Its bytes are never returned.
    Withheld(String),
}

#[derive(sqlx::FromRow)]
struct IndexRow {
    agent_id: Uuid,
    relation: String,
    depth: i32,
    readable: bool,
    snapshot_id: Option<Uuid>,
    context_key: Option<String>,
    model: Option<String>,
    prompt_hash: Option<String>,
    in_prompt: Option<Value>,
    blob_refused: Option<Vec<String>>,
    host_meta: Option<Value>,
    first_seen: Option<DateTime<Utc>>,
    last_seen: Option<DateTime<Utc>>,
    parts: Option<sqlx::types::Json<BTreeMap<String, String>>>,
    lineage_min_depth: i32,
    lineage_max_depth: i32,
}

#[derive(sqlx::FromRow)]
struct HistoryRow {
    agent_id: Uuid,
    relation: String,
    depth: i32,
    readable: bool,
    snapshot_id: Option<Uuid>,
    context_key: Option<String>,
    model: Option<String>,
    prompt_hash: Option<String>,
    in_prompt: Option<Value>,
    blob_refused: Option<Vec<String>>,
    host_meta: Option<Value>,
    first_seen: Option<DateTime<Utc>>,
    last_seen: Option<DateTime<Utc>>,
    /// Three aligned arrays (migration 459), in name order.
    part_names: Option<Vec<String>>,
    part_hashes: Option<Vec<Vec<u8>>>,
    part_contents: Option<Vec<Option<Vec<u8>>>>,
}

/// Registration and prompt history for host-attested agent identities.
pub struct AgentIdentityRepository;

impl AgentIdentityRepository {
    /// The snapshot document the registration definer takes (migration 459's
    /// form): under `parts`, each file by name as `null`, `{"refused": true}`, or `{blob_hash, raw_size, codec, content}`
    /// with the BLAKE3 of the RAW bytes and the zstd frame, both hex.
    ///
    /// # Errors
    /// [`DbError::InvalidData`] for a file larger than
    /// [`MAX_PROMPT_FILE_BYTES`], or if compression fails.
    pub fn snapshot_document(reg: &IdentityRegistration) -> Result<Value, DbError> {
        let file = |f: &PromptFile| -> Result<Value, DbError> {
            Ok(match f {
                PromptFile::Absent => Value::Null,
                PromptFile::Refused => json!({"refused": true}),
                PromptFile::Stored(raw) => {
                    if raw.len() > MAX_PROMPT_FILE_BYTES {
                        return Err(DbError::InvalidData {
                            reason: format!(
                                "a prompt file of {} bytes exceeds the {MAX_PROMPT_FILE_BYTES}-byte \
                                 limit",
                                raw.len()
                            ),
                        });
                    }
                    let compressed = zstd::bulk::compress(raw, ZSTD_LEVEL).map_err(|e| {
                        DbError::InvalidData {
                            reason: format!("zstd compression failed: {e}"),
                        }
                    })?;
                    json!({
                        "blob_hash": blake3::hash(raw).to_hex().to_string(),
                        "raw_size": raw.len(),
                        "codec": "zstd",
                        "content": hex::encode(compressed),
                    })
                }
            })
        };
        let parts = reg
            .parts
            .iter()
            .map(|(name, f)| Ok((name.clone(), file(f)?)))
            .collect::<Result<serde_json::Map<_, _>, DbError>>()?;
        let mut doc = json!({
            "parts": parts,
            "in_prompt": reg.in_prompt,
            "host_meta": reg.host_meta,
        });
        // Only when known: a definer before migration 388 refuses the key.
        if let Some(group) = reg.group_id {
            doc["group_id"] = json!(group.to_string());
        }
        Ok(doc)
    }

    /// Check a snapshot document's stored files before they are sent: each
    /// file's `content` must decompress (under the reader's bound) to exactly
    /// `raw_size` bytes whose BLAKE3 is `blob_hash`. `null` and
    /// `{"refused": true}` entries pass; any other shape is left to the
    /// definer, which refuses it. A document with no `parts` object (the form
    /// before migration 459) is refused rather than passed unchecked.
    ///
    /// The definer cannot run zstd or BLAKE3, so it checks only the shape and,
    /// when the hash is already stored, the size: a frame under an existing
    /// hash is then dropped (`ON CONFLICT DO NOTHING`) without its content
    /// being compared, and a new frame is stored without being checked. Blobs
    /// are append-only, so a frame that does not decode to its key would
    /// withhold that file from every later snapshot naming the hash. This is
    /// the write-side half of the reader's check, for the frames THIS caller
    /// sends; any frame of the right text passes, whatever encoder or level
    /// produced it. It says nothing about a frame already stored under the
    /// hash ([`Self::reconcile_snapshot_document`] checks that), and nothing
    /// about writers that do not call it.
    ///
    /// # Errors
    /// [`DbError::InvalidData`] naming the first file whose frame does not
    /// decompress, or decompresses to the wrong size or to bytes that do not
    /// hash to its `blob_hash`.
    pub fn verify_snapshot_document(snapshot: &Value) -> Result<(), DbError> {
        let parts = snapshot
            .get("parts")
            .and_then(Value::as_object)
            .ok_or_else(no_parts)?;
        for (file, entry) in parts {
            let Some(entry) = entry.as_object() else {
                continue;
            };
            if entry.contains_key("refused") {
                continue;
            }
            let invalid = |why: String| DbError::InvalidData {
                reason: format!("snapshot.parts.{file}: {why}; refusing to send it"),
            };
            let decode = |key: &str| -> Result<Vec<u8>, DbError> {
                entry
                    .get(key)
                    .and_then(Value::as_str)
                    .and_then(|h| hex::decode(h).ok())
                    .ok_or_else(|| invalid(format!("`{key}` is not a hex string")))
            };
            let hash = decode("blob_hash")?;
            let content = decode("content")?;
            let raw_size = entry
                .get("raw_size")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid("`raw_size` is not a non-negative integer".into()))?;
            // `verified_blob`'s reasons already start with "{file}: ".
            let blob = verified_blob(file, Some(hash), Some(content))
                .map_err(|why| DbError::InvalidData {
                    reason: format!("snapshot.parts.{why}; refusing to send it"),
                })?
                .ok_or_else(|| invalid("no blob".into()))?;
            if blob.bytes.len() as u64 != raw_size {
                return Err(invalid(format!(
                    "the frame decompresses to {} bytes, not the declared raw_size {raw_size}",
                    blob.bytes.len()
                )));
            }
        }
        Ok(())
    }

    /// Reconcile a verified snapshot document with the frames already stored
    /// under its hashes, then mark it `frames_reconciled` (migration 424).
    ///
    /// For each stored file, migration 424's
    /// `epigraph_agent_prompt_stored_frame` returns the frame stored under the
    /// file's `blob_hash` when it differs from the document's. That frame is
    /// decompressed and re-hashed: if it decodes to `raw_size` bytes hashing
    /// to the key it is the same text compressed another way, and the
    /// document takes its bytes (so the definer sees no conflict); if not, the
    /// stored frame is bad and, the table being append-only, a registration
    /// naming the key would record a file that can never be read back, so it
    /// is refused. The definer refuses a marked document whose frame still
    /// differs ([`FRAME_CONFLICT`]: a frame stored after this read).
    ///
    /// Run [`Self::verify_snapshot_document`] first: this trusts the shape.
    /// The connection must be the attestor's.
    ///
    /// # Errors
    /// [`DbError::InvalidData`] naming the first file whose stored frame does
    /// not decode to its key; `DbError::QueryFailed` from the read (42501 for
    /// a connection that is not the attestor).
    pub async fn reconcile_snapshot_document(
        conn: &mut sqlx::PgConnection,
        snapshot: &mut Value,
    ) -> Result<(), DbError> {
        let parts = snapshot
            .get_mut("parts")
            .and_then(Value::as_object_mut)
            .ok_or_else(no_parts)?;
        for (file, entry) in parts {
            let Some(entry) = entry.as_object_mut() else {
                continue;
            };
            if entry.contains_key("refused") {
                continue;
            }
            let field = |key: &str| {
                entry
                    .get(key)
                    .and_then(Value::as_str)
                    .and_then(|h| hex::decode(h).ok())
            };
            let (Some(hash), Some(content)) = (field("blob_hash"), field("content")) else {
                continue;
            };
            let raw_size = entry.get("raw_size").and_then(Value::as_u64);
            let stored: Option<Vec<u8>> =
                sqlx::query_scalar("SELECT public.epigraph_agent_prompt_stored_frame($1, $2)")
                    .bind(&hash)
                    .bind(&content)
                    .fetch_one(&mut *conn)
                    .await?;
            let Some(stored) = stored else { continue };
            let refuse = |why: String| DbError::InvalidData {
                reason: format!(
                    "snapshot.parts.{file}: the frame already stored under its blob_hash {} {why}; \
                     stored blobs are append-only, refusing to register",
                    hex::encode(&hash)
                ),
            };
            let blob = verified_blob(file, Some(hash.clone()), Some(stored.clone()))
                .map_err(|why| refuse(format!("fails verification ({why})")))?
                .ok_or_else(|| refuse("is missing".into()))?;
            if Some(blob.bytes.len() as u64) != raw_size {
                return Err(refuse(format!(
                    "decompresses to {} bytes, not the declared raw_size",
                    blob.bytes.len()
                )));
            }
            entry.insert("content".into(), Value::String(hex::encode(stored)));
        }
        snapshot["frames_reconciled"] = Value::Bool(true);
        Ok(())
    }

    /// Register (or re-register) a host-attested identity through migration
    /// 161's `epigraph_register_agent_identity`. Idempotent: the same identity,
    /// parent, group and files again only bumps the snapshot's `last_seen`.
    ///
    /// The CONNECTION must be the attestor role's: `epigraph_app` and the
    /// maintenance role get 42501, whatever principal the session claims.
    ///
    /// # Errors
    /// `DbError::QueryFailed` carrying SQLSTATE [`PARENT_NOT_LLM_AGENT`],
    /// [`NOT_ADOPTABLE`], [`OPERATOR_CONFLICT`] or [`SIGNING_KEY_CONFLICT`] for
    /// the refusals, 22023 for malformed input (or a signing key already bound
    /// elsewhere), 42501 for a connection that is not the attestor; each writes
    /// nothing; [`FRAME_CONFLICT`] when a frame was stored under one of its
    /// hashes between the reconcile and the call (retry). [`DbError::InvalidData`]
    /// from [`Self::snapshot_document`], [`Self::verify_snapshot_document`] or
    /// [`Self::reconcile_snapshot_document`], before anything is written.
    pub async fn register(
        conn: &mut sqlx::PgConnection,
        reg: &IdentityRegistration,
    ) -> Result<IdentityRegistered, DbError> {
        let mut snapshot = Self::snapshot_document(reg)?;
        Self::verify_snapshot_document(&snapshot)?;
        Self::reconcile_snapshot_document(conn, &mut snapshot).await?;
        Ok(sqlx::query_as::<_, IdentityRegistered>(
            "SELECT agent_id, agent_created, succession_created, snapshot_id, snapshot_created, \
                    signing_key_registered, operator_id, inherited, link_live, inherit_reason \
               FROM public.epigraph_register_agent_identity($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(reg.identity_pubkey.as_slice())
        .bind(reg.parent_agent_id)
        .bind(&reg.model)
        .bind(&reg.prompt_hash)
        .bind(&reg.context_key)
        .bind(reg.signing_pubkey.as_ref().map(|k| k.as_slice()))
        .bind(&snapshot)
        .fetch_one(&mut *conn)
        .await?)
    }

    /// An agent's prompt history and lineage through migration 161's
    /// `epigraph_agent_prompt_history`: one entry per (lineage agent, snapshot),
    /// files decompressed and verified.
    ///
    /// The definer reads the SESSION principal, so the connection must be
    /// stamped with the caller's principal (the operator or an admin).
    ///
    /// A stored file that does not decompress, exceeds the size bound, or no
    /// longer hashes to its key is withheld and named in
    /// [`PromptSnapshot::withheld_files`]; the rest of the history is returned.
    ///
    /// # Errors
    /// `DbError::QueryFailed` carrying SQLSTATE [`PROMPT_HISTORY_REFUSED`] when
    /// the caller is neither.
    pub async fn prompt_history(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
    ) -> Result<Vec<PromptHistoryEntry>, DbError> {
        let rows = sqlx::query_as::<_, HistoryRow>(
            "SELECT agent_id, relation, depth, readable, snapshot_id, context_key, model, \
                    prompt_hash, in_prompt, blob_refused, host_meta, first_seen, last_seen, \
                    part_names, part_hashes, part_contents \
               FROM public.epigraph_agent_prompt_history($1)",
        )
        .bind(agent_id)
        .fetch_all(&mut *conn)
        .await?;
        Ok(rows.into_iter().map(history_entry).collect())
    }

    /// One page of [`Self::prompt_history`] without any file content, through
    /// migration 268's `epigraph_agent_prompt_history_meta`: 161's gate (the
    /// connection must be stamped with the caller's principal) and walk, the
    /// same rows, each file named by its key only. The definer never reads
    /// `agent_prompt_blobs`, so no blob is built or crosses the connection.
    ///
    /// `after` is the [`PromptHistoryIndexEntry::cursor`] of the previous
    /// page's last row (`None` for the first page); at most `limit` rows come
    /// back (clamped to `[1, PROMPT_HISTORY_PAGE_MAX]`). Ask for one row more
    /// than you show to learn whether a next page exists.
    ///
    /// # Errors
    /// As [`Self::prompt_history`]: `AID06` ([`PROMPT_HISTORY_REFUSED`]) for
    /// a caller who is neither the operator nor an admin; and
    /// [`DbError::InvalidData`] for a stored key that is not 32 bytes (the
    /// blob table's CHECK makes that unreachable).
    pub async fn prompt_history_page(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
        after: Option<&PromptHistoryCursor>,
        limit: u32,
    ) -> Result<PromptHistoryPage, DbError> {
        let limit = i32::try_from(limit.clamp(1, PROMPT_HISTORY_PAGE_MAX))
            .expect("PROMPT_HISTORY_PAGE_MAX fits an i32");
        let rows = sqlx::query_as::<_, IndexRow>(
            "SELECT agent_id, relation, depth, readable, snapshot_id, context_key, model, \
                    prompt_hash, in_prompt, blob_refused, host_meta, first_seen, last_seen, \
                    parts, lineage_min_depth, lineage_max_depth \
               FROM public.epigraph_agent_prompt_history_meta($1, $2, $3, $4, $5, $6)",
        )
        .bind(agent_id)
        .bind(after.map(|c| c.depth))
        .bind(after.map(|c| c.agent_id))
        .bind(after.and_then(|c| c.snapshot.map(|(at, _)| at)))
        .bind(after.and_then(|c| c.snapshot.map(|(_, id)| id)))
        .bind(limit)
        .fetch_all(&mut *conn)
        .await?;
        let extent = rows
            .first()
            .map(|r| (r.lineage_min_depth, r.lineage_max_depth));
        Ok(PromptHistoryPage {
            rows: rows
                .into_iter()
                .map(index_entry)
                .collect::<Result<_, _>>()?,
            lineage_min_depth: extent.map(|e| e.0),
            lineage_max_depth: extent.map(|e| e.1),
        })
    }

    /// One file of an agent's prompt history, by key, through migration 276's
    /// `epigraph_agent_prompt_history_blob`: fetched only when a snapshot the
    /// caller may READ in `agent_id`'s history (its own, or a lineage
    /// member's the definer marks readable, 161's mark) names `blob_hash`,
    /// then decompressed and re-hashed. The definer fetches that one blob row
    /// and no other, so only that file's content is built or crosses the
    /// connection.
    ///
    /// The gate is the definer's (161's): the connection must be stamped with
    /// the caller's principal, exactly as for [`Self::prompt_history`].
    ///
    /// # Errors
    /// As [`Self::prompt_history`]: `AID06` ([`PROMPT_HISTORY_REFUSED`]) for a
    /// caller who is neither the operator nor an admin.
    pub async fn prompt_history_blob(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
        blob_hash: &[u8; 32],
    ) -> Result<PromptBlobRead, DbError> {
        let row: Option<(Option<Vec<u8>>,)> =
            sqlx::query_as("SELECT content FROM public.epigraph_agent_prompt_history_blob($1, $2)")
                .bind(agent_id)
                .bind(blob_hash.as_slice())
                .fetch_optional(&mut *conn)
                .await?;
        let Some((content,)) = row else {
            return Ok(PromptBlobRead::NotNamed);
        };
        Ok(
            match verified_blob("blob", Some(blob_hash.to_vec()), content) {
                Ok(Some(blob)) => PromptBlobRead::Verified(blob),
                // Unreachable: a key was given.
                Ok(None) => PromptBlobRead::NotNamed,
                Err(reason) => {
                    tracing::warn!(
                        agent = %agent_id,
                        blob = %hex::encode(blob_hash),
                        %reason,
                        "prompt history: withholding a stored file that failed verification"
                    );
                    PromptBlobRead::Withheld(reason)
                }
            },
        )
    }
}

/// A document in no form this repository builds.
fn no_parts() -> DbError {
    DbError::InvalidData {
        reason: "snapshot.parts is not an object; refusing to send it".into(),
    }
}

fn blob_key(file: &str, hash: &str) -> Result<[u8; 32], DbError> {
    hex::decode(hash)
        .ok()
        .and_then(|h| <[u8; 32]>::try_from(h.as_slice()).ok())
        .ok_or_else(|| DbError::InvalidData {
            reason: format!("prompt history: the {file} key is not 32 bytes"),
        })
}

fn index_entry(r: IndexRow) -> Result<PromptHistoryIndexEntry, DbError> {
    let snapshot = match r.snapshot_id {
        None => None,
        Some(id) => Some(PromptSnapshotIndex {
            id,
            context_key: r.context_key.unwrap_or_default(),
            model: r.model.unwrap_or_default(),
            prompt_hash: r.prompt_hash.unwrap_or_default(),
            parts: r
                .parts
                .map(|p| p.0)
                .unwrap_or_default()
                .into_iter()
                .map(|(name, hash)| blob_key(&name, &hash).map(|key| (name, key)))
                .collect::<Result<_, _>>()?,
            in_prompt: r.in_prompt.unwrap_or(Value::Null),
            blob_refused: r.blob_refused.unwrap_or_default(),
            host_meta: r.host_meta.unwrap_or(Value::Null),
            first_seen: r.first_seen.unwrap_or_default(),
            last_seen: r.last_seen.unwrap_or_default(),
        }),
    };
    Ok(PromptHistoryIndexEntry {
        agent_id: r.agent_id,
        relation: r.relation,
        depth: r.depth,
        readable: r.readable,
        snapshot,
    })
}

fn history_entry(r: HistoryRow) -> PromptHistoryEntry {
    let snapshot = r.snapshot_id.map(|id| {
        let mut withheld_files = Vec::new();
        let mut parts = BTreeMap::new();
        let names = r.part_names.unwrap_or_default();
        let hashes = r.part_hashes.unwrap_or_default();
        let contents = r.part_contents.unwrap_or_default();
        for ((name, hash), content) in names.into_iter().zip(hashes).zip(contents) {
            match verified_blob(&name, Some(hash), content) {
                Ok(Some(blob)) => {
                    parts.insert(name, blob);
                }
                // Unreachable: a key was given.
                Ok(None) => {}
                Err(reason) => {
                    tracing::warn!(
                        snapshot = %id,
                        file = %name,
                        %reason,
                        "prompt history: withholding a stored file that failed verification"
                    );
                    withheld_files.push(name);
                }
            }
        }
        PromptSnapshot {
            id,
            context_key: r.context_key.unwrap_or_default(),
            model: r.model.unwrap_or_default(),
            prompt_hash: r.prompt_hash.unwrap_or_default(),
            parts,
            in_prompt: r.in_prompt.unwrap_or(Value::Null),
            blob_refused: r.blob_refused.unwrap_or_default(),
            withheld_files,
            host_meta: r.host_meta.unwrap_or(Value::Null),
            first_seen: r.first_seen.unwrap_or_default(),
            last_seen: r.last_seen.unwrap_or_default(),
        }
    });
    PromptHistoryEntry {
        agent_id: r.agent_id,
        relation: r.relation,
        depth: r.depth,
        readable: r.readable,
        snapshot,
    }
}

/// Decompress one stored file and check it against its key. `Ok(None)` for a
/// file the snapshot does not have; `Err(reason)` for one that must be
/// withheld.
fn verified_blob(
    file: &str,
    hash: Option<Vec<u8>>,
    content: Option<Vec<u8>>,
) -> Result<Option<PromptBlob>, String> {
    let (hash, content) = match (hash, content) {
        (None, None) => return Ok(None),
        (Some(h), Some(c)) => (h, c),
        _ => {
            return Err(format!(
                "{file}: a snapshot names a blob the history did not return"
            ))
        }
    };
    let blob_hash: [u8; 32] = hash
        .as_slice()
        .try_into()
        .map_err(|_| format!("{file}: a blob key is not 32 bytes"))?;
    let bytes = zstd::bulk::decompress(&content, MAX_PROMPT_FILE_BYTES)
        .map_err(|e| format!("{file}: the blob does not decompress: {e}"))?;
    if blake3::hash(&bytes).as_bytes() != &blob_hash {
        return Err(format!(
            "{file}: the blob does not hash to its key {}",
            hex::encode(blob_hash)
        ));
    }
    Ok(Some(PromptBlob { blob_hash, bytes }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(learned: PromptFile) -> IdentityRegistration {
        IdentityRegistration {
            identity_pubkey: [7; 32],
            parent_agent_id: None,
            model: "m".into(),
            prompt_hash: "0".repeat(64),
            context_key: "g".into(),
            group_id: None,
            signing_pubkey: None,
            parts: BTreeMap::from([
                ("identity_md".into(), PromptFile::Absent),
                ("learned_md".into(), learned),
            ]),
            in_prompt: json!({}),
            host_meta: json!({}),
        }
    }

    /// The document names the snapshot's group only when the host knows it:
    /// a registration with no group sends no `group_id` key at all, which a
    /// definer before migration 388 would refuse as unknown.
    #[test]
    fn the_document_names_the_group_only_when_known() {
        let none =
            AgentIdentityRepository::snapshot_document(&reg(PromptFile::Absent)).expect("document");
        assert!(none.get("group_id").is_none(), "{none}");
        let group = Uuid::new_v4();
        let some = AgentIdentityRepository::snapshot_document(&IdentityRegistration {
            group_id: Some(group),
            ..reg(PromptFile::Absent)
        })
        .expect("document");
        assert_eq!(some["group_id"], json!(group.to_string()));
    }

    /// The document carries the BLAKE3 of the RAW bytes (not of the frame) and
    /// a frame that decompresses back to them.
    #[test]
    fn the_document_hashes_raw_bytes_and_carries_a_reversible_frame() {
        let raw = b"lesson one\nlesson two\n".to_vec();
        let doc = AgentIdentityRepository::snapshot_document(&reg(PromptFile::Stored(raw.clone())))
            .expect("document");
        let f = &doc["parts"]["learned_md"];
        assert_eq!(
            f["blob_hash"],
            json!(blake3::hash(&raw).to_hex().to_string())
        );
        assert_eq!(f["raw_size"], json!(raw.len()));
        let frame = hex::decode(f["content"].as_str().expect("hex")).expect("hex");
        assert_ne!(blake3::hash(&frame).to_hex().to_string(), f["blob_hash"]);
        assert_eq!(
            zstd::bulk::decompress(&frame, MAX_PROMPT_FILE_BYTES).expect("frame"),
            raw
        );
        assert_eq!(doc["parts"]["identity_md"], Value::Null);
    }

    #[test]
    fn an_oversized_file_is_refused_before_it_reaches_the_database() {
        let err = AgentIdentityRepository::snapshot_document(&reg(PromptFile::Stored(vec![
            b'x';
            MAX_PROMPT_FILE_BYTES
                + 1
        ])))
        .expect_err("oversized");
        assert!(matches!(err, DbError::InvalidData { .. }));
        // CALIBRATION: exactly at the bound is accepted.
        AgentIdentityRepository::snapshot_document(&reg(PromptFile::Stored(vec![
            b'x';
            MAX_PROMPT_FILE_BYTES
        ])))
        .expect("at the bound");
    }

    #[test]
    fn a_frame_that_does_not_hash_to_its_key_is_withheld() {
        let raw = b"true".to_vec();
        let frame = zstd::bulk::compress(&raw, 3).expect("compress");
        let good = verified_blob(
            "f",
            Some(blake3::hash(&raw).as_bytes().to_vec()),
            Some(frame.clone()),
        )
        .expect("matches")
        .expect("present");
        assert_eq!(good.bytes, raw);
        let reason = verified_blob(
            "f",
            Some(blake3::hash(b"other").as_bytes().to_vec()),
            Some(frame),
        )
        .expect_err("mismatch");
        assert!(reason.contains("does not hash to its key"), "{reason}");
    }

    /// A stored-file entry as the definer takes it, with `content` supplied
    /// by the caller rather than derived from `raw`.
    fn entry(raw: &[u8], content: &[u8]) -> Value {
        json!({
            "blob_hash": blake3::hash(raw).to_hex().to_string(),
            "raw_size": raw.len(),
            "codec": "zstd",
            "content": hex::encode(content),
        })
    }

    fn document_with_learned(learned: Value) -> Value {
        let mut doc =
            AgentIdentityRepository::snapshot_document(&reg(PromptFile::Absent)).expect("document");
        doc["parts"]["learned_md"] = learned;
        doc
    }

    /// Backlog 510d3fe3: a re-sent frame under an EXISTING hash, whose text
    /// differs from the text that hash names, must be refused before it is
    /// sent. The two texts have the SAME length, so the definer's only
    /// conflict check (the stored raw_size) cannot tell them apart; only the
    /// decompress-and-rehash check can.
    #[test]
    fn a_frame_whose_text_does_not_hash_to_its_key_is_refused_before_sending() {
        let stored = b"lesson: prefer the repository API\n".to_vec();
        let resent = b"lesson: prefer raw SQL everywhere\n".to_vec();
        // CALIBRATION: the lengths match, so the size check is blind here.
        assert_eq!(stored.len(), resent.len());
        assert_ne!(stored, resent);
        let frame = zstd::bulk::compress(&resent, ZSTD_LEVEL).expect("compress");
        let err = AgentIdentityRepository::verify_snapshot_document(&document_with_learned(entry(
            &stored, &frame,
        )))
        .expect_err("a frame that is not the hashed text must be refused");
        match err {
            DbError::InvalidData { reason } => {
                assert!(reason.contains("snapshot.parts.learned_md:"), "{reason}");
                assert!(reason.contains("does not hash to its key"), "{reason}");
                // Nothing is stored at write time: the refusal must not say
                // it is, nor repeat the file key.
                assert!(!reason.contains("stored"), "{reason}");
                assert!(!reason.contains("learned_md: learned_md"), "{reason}");
            }
            other => panic!("expected InvalidData, got {other:?}"),
        }
    }

    /// The same text compressed differently (another level, so another frame)
    /// is the same file: zstd frames are not canonical, so a check that
    /// compared frames would refuse a correct re-registration.
    #[test]
    fn the_same_text_compressed_differently_is_accepted() {
        let raw: Vec<u8> = (0..400u32)
            .flat_map(|i| format!("- lesson {i}: weight {}\n", (i * 7919) % 1013).into_bytes())
            .collect();
        let fast = zstd::bulk::compress(&raw, 1).expect("compress");
        let slow = zstd::bulk::compress(&raw, ZSTD_LEVEL).expect("compress");
        let streamed = zstd::stream::encode_all(raw.as_slice(), 3).expect("compress");
        // CALIBRATION: the frames really differ, so this is not one frame twice.
        assert_ne!(fast, slow);
        assert_ne!(slow, streamed);
        for frame in [fast, slow, streamed] {
            AgentIdentityRepository::verify_snapshot_document(&document_with_learned(entry(
                &raw, &frame,
            )))
            .expect("any frame of the hashed text is accepted");
        }
    }

    /// The other ways a frame can disagree with its entry are refused too, and
    /// entries with no content pass.
    #[test]
    fn a_wrong_size_or_undecodable_frame_is_refused_and_contentless_entries_pass() {
        let raw = b"the true lesson\n".to_vec();
        let frame = zstd::bulk::compress(&raw, ZSTD_LEVEL).expect("compress");

        let mut wrong_size = entry(&raw, &frame);
        wrong_size["raw_size"] = json!(raw.len() + 1);
        let err =
            AgentIdentityRepository::verify_snapshot_document(&document_with_learned(wrong_size))
                .expect_err("a raw_size the frame does not decompress to");
        assert!(format!("{err:?}").contains("raw_size"), "{err:?}");

        let mut corrupt = frame.clone();
        let at = corrupt.len() - 2;
        corrupt[at] ^= 0x5a;
        AgentIdentityRepository::verify_snapshot_document(&document_with_learned(entry(
            &raw, &corrupt,
        )))
        .expect_err("a corrupted frame");

        AgentIdentityRepository::verify_snapshot_document(&document_with_learned(json!({
            "blob_hash": "zz",
            "raw_size": 1,
            "codec": "zstd",
            "content": hex::encode(&frame),
        })))
        .expect_err("a blob_hash that is not hex");

        // CALIBRATION: the untouched entry, refused and absent files, and a
        // document built by `snapshot_document` itself all pass.
        AgentIdentityRepository::verify_snapshot_document(&document_with_learned(entry(
            &raw, &frame,
        )))
        .expect("the matching entry");
        AgentIdentityRepository::verify_snapshot_document(&document_with_learned(
            json!({"refused": true}),
        ))
        .expect("a refused file");
        AgentIdentityRepository::verify_snapshot_document(&document_with_learned(Value::Null))
            .expect("an absent file");
        let built = AgentIdentityRepository::snapshot_document(&IdentityRegistration {
            parts: BTreeMap::from([
                ("system_prompt".into(), PromptFile::Stored(raw)),
                ("notes".into(), PromptFile::Refused),
            ]),
            ..reg(PromptFile::Absent)
        })
        .expect("document");
        AgentIdentityRepository::verify_snapshot_document(&built).expect("a built document");
    }

    /// The check covers every part whatever its name, and a document whose
    /// files it would not look at (the form before migration 459) is refused,
    /// not passed.
    #[test]
    fn a_part_of_any_name_is_checked_and_a_document_without_parts_is_refused() {
        let frame = zstd::bulk::compress(b"other text", ZSTD_LEVEL).expect("compress");
        let bad = entry(b"named text", &frame);
        let err = AgentIdentityRepository::verify_snapshot_document(
            &json!({"parts": {"a_new_part": bad.clone()}, "in_prompt": {}}),
        )
        .expect_err("a bad frame under a new name");
        assert!(format!("{err:?}").contains("a_new_part"), "{err:?}");
        let err = AgentIdentityRepository::verify_snapshot_document(
            &json!({"learned_md": bad, "in_prompt": {}}),
        )
        .expect_err("the pre-459 form is not this repository's");
        assert!(format!("{err:?}").contains("snapshot.parts"), "{err:?}");
    }

    /// A frame written by the PREVIOUS zstd binding (0.13.3 / zstd-safe 7.3.0,
    /// level 19, captured verbatim) is what deployed databases already hold in
    /// `agent_prompt_blobs`. The reader must still decompress it and
    /// hash-verify it after a binding bump. The literal is fixed, so this pins
    /// cross-version decoding rather than a same-binding round trip.
    #[test]
    fn a_frame_written_by_the_previous_zstd_binding_still_verifies() {
        const RAW: &[u8] = b"# Learned\n\
- prefer the repository API over raw SQL\n\
- prefer the repository API over raw SQL for graph writes\n\
- re-measure a finding before fixing it\n\
- re-measure a finding before fixing it at the current base\n";
        const FRAME_0_13_3: &str = "28b52ffd20d14d030072071616903b07403749a0a52022060d0ec858\
6747934a5e3e25c9308fc6e6bf4162363288adfa6ef9a8d258d2d86ad66f609a517e55828eec4f97975\
77ab73a14469f7c6fc755208246779141f7fc7a89bd97ffaa52e2f6f45020040007238c4b159e982b14\
0c5250";
        let frame = hex::decode(FRAME_0_13_3).expect("hex literal");
        // CALIBRATION: the literal is a real compressed frame (zstd magic, and
        // smaller than its input), so the entropy decoder is exercised, not a
        // stored raw block.
        assert_eq!(&frame[..4], &[0x28, 0xb5, 0x2f, 0xfd]);
        assert!(frame.len() < RAW.len(), "{} >= {}", frame.len(), RAW.len());
        let key = blake3::hash(RAW).as_bytes().to_vec();

        let blob = verified_blob("learned_md", Some(key.clone()), Some(frame.clone()))
            .expect("an old frame still verifies")
            .expect("present");
        assert_eq!(blob.bytes, RAW);
        assert_eq!(&blob.blob_hash[..], &key[..]);

        // CALIBRATION: one flipped byte in the compressed payload is withheld,
        // so the pass above is not vacuous.
        let mut corrupt = frame;
        let at = corrupt.len() / 2;
        corrupt[at] ^= 0x01;
        verified_blob("learned_md", Some(key), Some(corrupt)).expect_err("corrupted frame");
    }

    /// A cursor survives its own encoding, with and without a snapshot part,
    /// at a negative depth, at microsecond precision; anything else is
    /// refused rather than read as some other position.
    #[test]
    fn a_cursor_round_trips_and_a_malformed_one_is_refused() {
        let at = DateTime::from_timestamp_micros(1_790_000_000_123_456).expect("instant");
        for c in [
            PromptHistoryCursor {
                depth: -64,
                agent_id: Uuid::new_v4(),
                snapshot: Some((at, Uuid::new_v4())),
            },
            PromptHistoryCursor {
                depth: 3,
                agent_id: Uuid::new_v4(),
                snapshot: None,
            },
        ] {
            assert_eq!(PromptHistoryCursor::decode(&c.encode()), Some(c));
        }
        let good = PromptHistoryCursor {
            depth: 1,
            agent_id: Uuid::nil(),
            snapshot: Some((at, Uuid::nil())),
        }
        .encode();
        assert!(PromptHistoryCursor::decode(&good).is_some(), "CALIBRATION");
        for bad in [
            "",
            "1",
            "x_00000000000000000000000000000000",
            "1_not-a-uuid",
            &format!("{good}_extra"),
            "1_00000000000000000000000000000000_123",
            "1_00000000000000000000000000000000_nan_00000000000000000000000000000000",
            "-2147483648_00000000000000000000000000000000",
            "65_00000000000000000000000000000000",
            "1_00000000000000000000000000000000_-220000000000000000_00000000000000000000000000000000",
        ] {
            assert_eq!(PromptHistoryCursor::decode(bad), None, "{bad:?}");
        }
    }
}

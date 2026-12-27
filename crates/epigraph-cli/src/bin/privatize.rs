//! `epigraph-privatize` — the client half of the D4 seal ceremony.
//!
//! FINAL-PLAN §6.5.6: seal is two-phase and client-driven, and **the server
//! never sees a key**. This binary is the other end of that sentence. It reads
//! a plan's seal manifest over HTTP, pads and encrypts every member of the
//! §6.5.4 trusted computing base under a key derived locally, and posts the
//! ciphertext back. Unseal is the mirror; reseal does both, one page at a time: an
//! unseal under the retiring epoch's key, then a seal under the active one.
//!
//! # It talks HTTP, and holds no database connection
//!
//! Deliberately, for the reason `epigraph-group`'s header gives about key
//! material: the property seal buys is that the plaintext and the key never
//! coexist in a process the database operator controls. A CLI that opened a
//! pool would put the key one `DATABASE_URL` away from the rows it protects,
//! and would also have to reimplement §6.6's three authorization conditions,
//! which live in the route. So the authority is the bearer token, the
//! server-side checks are the server's, and this process holds exactly one
//! thing the server does not: the key.
//!
//! A consequence worth stating rather than discovering: it reads no
//! `DATABASE_URL` and therefore has nothing for
//! `epigraph-db/tests/no_unmaintained_dsn.rs` to require a maintenance fallback
//! for.
//!
//! # Key material on the command line
//!
//! `--base-key-file` reads a key from a file, in the format `epigraph-group`'s
//! option of that name reads, or from standard input when the path is `-`;
//! `reseal` has `--old-base-key-file` and `--new-base-key-file`. A key file that
//! the group or every local user may read is used, with a warning on stderr.
//! The `-hex` options still work and warn that they are deprecated: an argument
//! is visible in `ps` and in a shell history. None of this is a KMS;
//! §6.5.6's preferred custody is a KMS handle in
//! `groups.properties->>'kms_key_ref'`, and wiring one is deployment-specific
//! work this binary deliberately does not guess at.
//!
//! # Every key is given with its epoch
//!
//! `EPOCH=PATH` (`EPOCH=-` for standard input) or `EPOCH=HEX`. The server says
//! which epoch is active; only the
//! key holder knows which epoch a key belongs to. With both, a key is never used
//! at another epoch than its own, whatever happens to the group in between: a
//! ciphertext made with a retiring key and labelled with the new epoch would open
//! under neither. The keys that open content may be several, because a plan's
//! claims can be sealed under more than one retired epoch.
//!
//! # A key is tried before it seals anything
//!
//! A mistyped key encrypts as well as a right one, and the text is gone when the
//! typing is. So before a seal the client decrypts one ciphertext the group
//! already holds at the active epoch. There is none at the first seal of an epoch,
//! and nobody but the key holder can tell then; that seal wants the fingerprint
//! `epigraph-group` printed with the key (`--first-use`). A check value stored on
//! the server would leave the same gap at first use, and would put something
//! derived from the key where the key is not supposed to be.
//!
//! # What the plaintext encoding is, and why it is JSON
//!
//! `labels`, `properties` and an evidence row's `raw_content` are encrypted as
//! their JSON encodings rather than as bare bytes. For `raw_content` that is
//! load-bearing: the column is NULLABLE, and `null` and `""` are different
//! states a ciphertext of the empty string could not tell apart. Restoring a
//! NULL as an empty string would fail `evidence`'s own consumers quietly, so
//! the nullness rides inside the plaintext where the AAD authenticates it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::process::ExitCode;

use base64::Engine as _;
use clap::parser::ValueSource;
use clap::{ArgMatches, Parser, Subcommand};
use epigraph_cli::key_input::{is_stdin, read_key_file, warn_key_argument};
use epigraph_crypto::{base_key_fingerprint, derive_epoch_key, EncryptedPayload};
use epigraph_privacy::{
    decrypt_content, encrypt_content, encryptor::FieldTag, pad, unpad, PAD_BUCKETS,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// How stderr names this program.
const PROGRAM: &str = "epigraph-privatize";

/// The client half of the D4 seal ceremony.
#[derive(Parser)]
#[command(name = "epigraph-privatize", version, about, long_about = None)]
struct Cli {
    /// Base URL of the EpiGraph API, e.g. `https://epigraph.example/`.
    #[arg(long, env = "EPIGRAPH_API", hide_env_values = true)]
    api: String,
    /// Bearer token for an instance admin who also administers the plan's
    /// target group (FINAL-PLAN §6.6).
    #[arg(long, env = "EPIGRAPH_TOKEN", hide_env_values = true)]
    token: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Seal an applied `mode='seal'` plan: manifest, encrypt, commit.
    Seal {
        /// The plan.
        #[arg(long)]
        plan: Uuid,
        /// The group base key and its epoch, `EPOCH=HEX` (64 hex characters).
        /// Deprecated: prefer `--base-key-file`, which keeps the key out of the
        /// process list. The variable is not deprecated.
        #[arg(
            long,
            value_name = "EPOCH=HEX",
            env = "EPIGRAPH_GROUP_BASE_KEY",
            hide_env_values = true,
            conflicts_with = "base_key_file"
        )]
        base_key_hex: Option<String>,
        /// The key's epoch and a file holding it as 64 hex characters; `EPOCH=-`
        /// reads standard input.
        #[arg(long, value_name = "EPOCH=PATH")]
        base_key_file: Option<String>,
        /// The key's fingerprint, as `epigraph-group` printed it. Needed for the
        /// first seal of an epoch, when there is no ciphertext to try the key on.
        #[arg(long, value_name = "FINGERPRINT")]
        first_use: Option<String>,
    },
    /// Unseal a sealed plan: manifest, decrypt, commit the plaintext back.
    Unseal {
        /// The plan.
        #[arg(long)]
        plan: Uuid,
        /// A base key the content was sealed under and its epoch, `EPOCH=HEX`.
        /// Repeat it, or separate with commas, for a plan sealed under several.
        /// Deprecated: prefer `--base-key-file`, which keeps the key out of the
        /// process list. The variable is not deprecated.
        #[arg(
            long,
            value_name = "EPOCH=HEX",
            value_delimiter = ',',
            env = "EPIGRAPH_GROUP_BASE_KEY",
            hide_env_values = true
        )]
        base_key_hex: Vec<String>,
        /// An epoch and a file holding its base key. Repeatable.
        #[arg(long, value_name = "EPOCH=PATH")]
        base_key_file: Vec<String>,
    },
    /// Re-seal after a key rotation, a page at a time: unseal under the retired
    /// epochs' keys, then seal under the active one's. Run it again to finish a run
    /// that stopped, with the key of the epoch that is active then.
    ///
    /// This is §6.7 point 3's ceremony, and it is the only thing that lets
    /// `groups.reseal_required_at` be cleared: rotation retires an epoch
    /// without re-encrypting anything, so every ciphertext row stays bound to
    /// the retired epoch until it is moved by a key holder.
    Reseal {
        /// The plan.
        #[arg(long)]
        plan: Uuid,
        /// A base key the content is sealed under now and its epoch, `EPOCH=HEX`.
        /// Repeat it, or separate with commas, when more than one epoch has
        /// retired since the plan was sealed.
        /// Deprecated: prefer `--old-base-key-file`, which keeps the key out of the
        /// process list. The variable is not deprecated.
        #[arg(
            long,
            value_name = "EPOCH=HEX",
            value_delimiter = ',',
            env = "EPIGRAPH_GROUP_OLD_BASE_KEY",
            hide_env_values = true
        )]
        old_base_key_hex: Vec<String>,
        /// An epoch and a file holding its base key. Repeatable.
        #[arg(long, value_name = "EPOCH=PATH")]
        old_base_key_file: Vec<String>,
        /// The base key to re-seal under and its epoch, which must be the active
        /// one, `EPOCH=HEX`.
        /// Deprecated: prefer `--new-base-key-file`, which keeps the key out of the
        /// process list. The variable is not deprecated.
        #[arg(
            long,
            value_name = "EPOCH=HEX",
            env = "EPIGRAPH_GROUP_BASE_KEY",
            hide_env_values = true,
            conflicts_with = "new_base_key_file"
        )]
        new_base_key_hex: Option<String>,
        /// That epoch and a file holding its base key; `EPOCH=-` reads standard
        /// input.
        #[arg(long, value_name = "EPOCH=PATH")]
        new_base_key_file: Option<String>,
        /// The new key's fingerprint, as `epigraph-group` printed it. Needed for
        /// the first seal of an epoch, when there is no ciphertext to try the key on.
        #[arg(long, value_name = "FINGERPRINT")]
        first_use: Option<String>,
    },
}

// ---------------------------------------------------------------------------
// Wire types. Mirrors of those in `epigraph-api`'s `routes/privatization.rs`, declared here
// rather than imported: `epigraph-cli` does not depend on `epigraph-api`, and
// making it do so to share four structs would link the whole server into the
// tool that holds the key.
// ---------------------------------------------------------------------------

#[derive(Deserialize, Debug)]
struct SealManifest {
    /// The largest request body the server reads.
    #[serde(default = "default_max_request_bytes")]
    max_request_bytes: usize,
    epoch: i32,
    pad_to: i32,
    manifest_digest: String,
    next_cursor: Option<Uuid>,
    items: Vec<SealManifestEntry>,
}

#[derive(Serialize, Deserialize, Debug)]
struct SealManifestEntry {
    claim_id: Uuid,
    content: String,
    labels: Vec<String>,
    properties: serde_json::Value,
    versions: Vec<ManifestVersion>,
    evidence: Vec<ManifestEvidence>,
}

#[derive(Serialize, Deserialize, Debug)]
struct ManifestVersion {
    id: Uuid,
    content: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct ManifestEvidence {
    id: Uuid,
    raw_content: Option<String>,
    properties: serde_json::Value,
}

#[derive(Serialize, Debug)]
struct SealCommitRequest {
    manifest_digest: String,
    epoch: i32,
    items: Vec<SealCommitEntry>,
}

#[derive(Serialize, Debug)]
struct SealCommitEntry {
    claim_id: Uuid,
    content_ct_b64: String,
    labels_ct_b64: String,
    properties_ct_b64: String,
    content_hash_b64: String,
    versions: Vec<CommitVersion>,
    evidence: Vec<CommitEvidence>,
}

#[derive(Serialize, Deserialize, Debug)]
struct CommitVersion {
    id: Uuid,
    ct_b64: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct CommitEvidence {
    id: Uuid,
    ct_b64: String,
    props_ct_b64: String,
}

#[derive(Deserialize, Debug)]
struct UnsealManifest {
    /// The largest request body the server reads.
    #[serde(default = "default_max_request_bytes")]
    max_request_bytes: usize,
    next_cursor: Option<Uuid>,
    active_epoch: Option<i32>,
    seal_refusal: Option<String>,
    left_open: Vec<Uuid>,
    key_check: Option<KeyCheck>,
    items: Vec<UnsealManifestEntry>,
}

/// A ciphertext the group holds at its active epoch.
#[derive(Deserialize, Debug)]
struct KeyCheck {
    claim_id: Uuid,
    content_ct_b64: String,
}

#[derive(Deserialize, Debug)]
struct UnsealManifestEntry {
    claim_id: Uuid,
    epoch: i32,
    ciphertext_digest: String,
    pad_to: i32,
    content_ct_b64: String,
    labels_ct_b64: Option<String>,
    properties_ct_b64: Option<String>,
    versions: Vec<CommitVersion>,
    evidence: Vec<CommitEvidence>,
}

#[derive(Serialize, Debug)]
struct UnsealCommitRequest {
    /// Whether these claims are sealed again next. The server opens nothing for
    /// a request that does not say.
    reseal: bool,
    items: Vec<UnsealCommitEntry>,
}

#[derive(Serialize, Debug)]
struct UnsealCommitEntry {
    claim_id: Uuid,
    /// The ciphertext this text came from, as the manifest named it. The server
    /// refuses the commit if the claim holds another one by then.
    epoch: i32,
    ciphertext_digest: String,
    content: String,
    content_hash_b64: String,
    labels: Vec<String>,
    properties: serde_json::Value,
    versions: Vec<ManifestVersion>,
    evidence: Vec<ManifestEvidence>,
}

#[derive(Deserialize, Debug)]
struct CommitResponse {
    committed: usize,
    already_done: usize,
}

// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> ExitCode {
    let (cli, matches): (Cli, _) = epigraph_cli::quiet_args::parse_with_matches_or_exit();
    for flag in keys_on_the_command_line(&matches) {
        warn_key_argument(
            PROGRAM,
            &format!("--{flag}-hex"),
            &format!("--{flag}-file EPOCH=PATH, or --{flag}-file EPOCH=- for standard input"),
        );
    }
    match run(cli).await {
        Ok(report) => {
            println!("{report}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("epigraph-privatize: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<String, String> {
    let client = reqwest::Client::new();
    let ctx = Ctx {
        client,
        api: cli.api.trim_end_matches('/').to_string(),
        token: cli.token,
    };

    match cli.command {
        Command::Seal {
            plan,
            base_key_hex,
            base_key_file,
            first_use,
        } => {
            let key = sealing_key(
                "base-key",
                base_key_hex.as_deref(),
                base_key_file.as_deref(),
            )?;
            check_sealing_key(&ctx, plan, &key, first_use.as_deref()).await?;
            let sealed = seal_plan(&ctx, plan, &key, false).await?;
            sealed.refuse_too_large()?;
            Ok(format!(
                "sealed {} claim(s); {} already carried ciphertext",
                sealed.committed, sealed.already
            ))
        }
        Command::Unseal {
            plan,
            base_key_hex,
            base_key_file,
        } => {
            one_reads_stdin(&base_key_file)?;
            let keys = opening_keys("base-key", &base_key_hex, &base_key_file)?;
            let (claims, already) = unseal_plan(&ctx, plan, &keys).await?;
            Ok(format!(
                "unsealed {claims} claim(s); {already} were already plaintext"
            ))
        }
        Command::Reseal {
            plan,
            old_base_key_hex,
            old_base_key_file,
            new_base_key_hex,
            new_base_key_file,
            first_use,
        } => {
            one_reads_stdin(old_base_key_file.iter().chain(&new_base_key_file))?;
            let old = opening_keys("old-base-key", &old_base_key_hex, &old_base_key_file)?;
            let new = sealing_key(
                "new-base-key",
                new_base_key_hex.as_deref(),
                new_base_key_file.as_deref(),
            )?;
            let done = reseal_plan(&ctx, plan, &old, &new, first_use.as_deref()).await?;
            Ok(format!(
                "resealed {} claim(s) under the active epoch; {} were already sealed under it, \
                 and {} left open by an earlier run were sealed first",
                done.resealed, done.already_current, done.finished
            ))
        }
    }
}

/// Everything a request needs.
struct Ctx {
    client: reqwest::Client,
    api: String,
    token: String,
}

impl Ctx {
    async fn get<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T, String> {
        let url = format!("{}{path}", self.api);
        let resp = self
            .client
            .get(&url)
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|e| format!("GET {path} on the --api server: {}", e.without_url()))?;
        decode(resp, path).await
    }

    async fn post<B: Serialize, T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, String> {
        let url = format!("{}{path}", self.api);
        let resp = self
            .client
            .post(&url)
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .await
            .map_err(|e| format!("POST {path} on the --api server: {}", e.without_url()))?;
        decode(resp, path).await
    }
}

/// Turn a response into `T`, or into a message that carries the server's own.
///
/// The server's refusals are the interesting output of this tool — a `409` on a
/// stale manifest digest and a `400` on a missing TCB member are both things the
/// operator must read, not a generic "request failed". It names the path and not the
/// address, which is an argument.
async fn decode<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
    path: &str,
) -> Result<T, String> {
    let status = resp.status();
    let body = resp.text().await.map_err(|e| {
        format!(
            "{path}: could not read the response body: {}",
            e.without_url()
        )
    })?;
    if !status.is_success() {
        return Err(format!("{path}: HTTP {status}: {body}"));
    }
    serde_json::from_str(&body).map_err(|e| format!("{path}: unexpected response shape: {e}"))
}

/// How many claims a re-seal opens at once. Smaller than a manifest page can be,
/// because it bounds what is in plaintext on the server if the run stops.
const RESEAL_PAGE: usize = 50;

/// The most claims a manifest page holds, which is also what it holds when no
/// `limit` is given.
const MANIFEST_PAGE: usize = 500;

/// The request limit of a server whose manifest does not name one.
fn default_max_request_bytes() -> usize {
    10 * 1024 * 1024
}

/// What a commit's body takes besides its items.
const ENVELOPE_BYTES: usize = 1024;

/// The bytes left for a commit's items in a body the server reads.
fn room_for_items(max_request_bytes: usize) -> usize {
    max_request_bytes.saturating_sub(ENVELOPE_BYTES)
}

/// The bytes `value` takes in a request body, with the comma after it.
fn wire_bytes<T: Serialize>(value: &T) -> Result<usize, String> {
    serde_json::to_vec(value)
        .map(|v| v.len() + 1)
        .map_err(|e| format!("encoding a commit item: {e}"))
}

/// The start of a refusal to open a claim whose seal would not fit in a request.
/// Nothing was opened.
const RESEAL_TOO_LARGE: &str = "SLP04: ";

/// Whether the server refused a request for its size, and so applied none of it.
fn refused_for_size(error: &str) -> bool {
    error.contains("HTTP 413") || (error.contains("HTTP 409") && error.contains(RESEAL_TOO_LARGE))
}

/// Say which claims a run passed over for their size, and what is true of them.
fn too_large_message(ids: &[Uuid], max_request_bytes: usize, state: &str) -> String {
    format!(
        "{} claim(s) are too large for one request to this server, which reads at most \
         {max_request_bytes} bytes, and {state}: {}. Raise the server's request limit \
         (EPIGRAPH_MAX_REQUEST_BYTES) and run this again",
        ids.len(),
        listed(ids)
    )
}

/// What a re-seal did.
#[derive(Debug, Default, PartialEq, Eq)]
struct Resealed {
    /// Claims moved from an older epoch to the active one.
    resealed: usize,
    /// Claims that were bound to the active epoch already.
    already_current: usize,
    /// Claims an earlier run had opened and not sealed.
    finished: usize,
}

/// What one walk of the seal manifest did.
#[derive(Debug, Default)]
struct Sealed {
    /// Claims this walk sealed.
    committed: usize,
    /// Claims that carried ciphertext already.
    already: usize,
    /// Every claim it posted: each carries ciphertext now.
    claims: BTreeSet<Uuid>,
    /// Claims it passed over because no request holds them. They are as they were.
    too_large: Vec<Uuid>,
    /// The request limit the server named.
    max_request_bytes: usize,
}

impl Sealed {
    /// The error a walk ends with when it passed a claim over.
    fn refuse_too_large(&self) -> Result<(), String> {
        if self.too_large.is_empty() {
            return Ok(());
        }
        Err(format!(
            "sealed {} claim(s); {}",
            self.committed,
            too_large_message(
                &self.too_large,
                self.max_request_bytes,
                "are still in plaintext on the server"
            )
        ))
    }
}

/// `ids`, comma separated, for a message.
fn listed<'a>(ids: impl IntoIterator<Item = &'a Uuid>) -> String {
    ids.into_iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Refuse a sealing key that is not the active epoch's, before it seals anything.
///
/// The epoch must match, the key must open a ciphertext the group already holds at
/// that epoch, and where there is none `first_use` must be the key's fingerprint.
async fn check_sealing_key(
    ctx: &Ctx,
    plan: Uuid,
    key: &EpochKey,
    first_use: Option<&str>,
) -> Result<(), String> {
    let page: UnsealManifest = ctx
        .get(&manifest_path(plan, "unseal-manifest", None, "limit=1"))
        .await?;
    let waiting = if page.left_open.is_empty() {
        String::new()
    } else {
        format!(
            ". {} claim(s) an earlier re-seal opened are still in plaintext on the server",
            page.left_open.len()
        )
    };
    let active = page
        .active_epoch
        .ok_or("the target group has no active key epoch to seal under; nothing was sealed")?;
    if active != key.epoch_i32()? {
        return Err(format!(
            "the key given is for epoch {}, and the group's active epoch is {active}; nothing was \
             sealed{waiting}",
            key.epoch
        ));
    }
    let fingerprint = base_key_fingerprint(&key.base_key, key.epoch);
    if first_use.is_some_and(|given| !given.trim().eq_ignore_ascii_case(&fingerprint)) {
        return Err(format!(
            "the key given for epoch {} does not have the fingerprint --first-use names. Give the \
             fingerprint `epigraph-group` printed when it made or unwrapped the key; nothing was \
             sealed{waiting}",
            key.epoch
        ));
    }
    match &page.key_check {
        Some(held) => open_sealed(
            &held.content_ct_b64,
            &derive_epoch_key(&key.base_key, key.epoch),
            held.claim_id,
            key.epoch,
            FieldTag::Content,
        )
        .map(|_| ())
        .map_err(|e| {
            format!(
                "the key given for epoch {} does not open what the group already sealed at that \
                 epoch, so nothing was sealed{waiting}: {e}",
                key.epoch
            )
        }),
        None if first_use.is_some() => Ok(()),
        None => Err(format!(
            "nothing is sealed at epoch {} yet, so there is no ciphertext to try this key on, and \
             text sealed under a mistyped key cannot be read again. Add `--first-use` with the \
             fingerprint `epigraph-group` printed when it made or unwrapped the key, copied from \
             there. Nothing was sealed{waiting}",
            key.epoch
        )),
    }
}

/// Move a plan's claims from the epochs they are sealed under to the active one.
///
/// # At most one page is open at a time
///
/// Between a claim's unseal and its seal its plaintext is on the server. That
/// cannot be avoided, because the server cannot transcode a ciphertext it cannot
/// read; what can be is opening the whole plan before sealing any of it. Each
/// page is opened and sealed before the next is read.
///
/// # Nothing is opened that could not be sealed again
///
/// The server says so with every page (`seal_refusal`), and it is read before
/// the page is opened. The page is also decrypted in full before it is posted,
/// so a wrong or missing old key opens nothing. The size of each claim's seal is
/// worked out then too, by making it: a claim whose seal the server would not read
/// stays sealed, the others are re-sealed, and the run ends with an error that
/// names it. The server checks the same before it opens, with whatever was
/// recorded about the claim since it was sealed.
///
/// # A rotation in the middle stops it
///
/// Every page is sealed at the epoch the new key belongs to, or not at all. The
/// next run takes the newer epoch's key as the new one, and this one's with the
/// old ones.
///
/// # A run that stopped is finished by running it again
///
/// The first step seals what an earlier re-seal opened and did not seal, and only
/// that: a claim an admin unsealed for good stays open. A claim already bound to the
/// active epoch is passed over.
///
/// # A claim left open is an error
///
/// The run fails, naming the claims, when it sealed fewer than it opened, and
/// when the server still holds a claim an earlier run of this plan opened.
async fn reseal_plan(
    ctx: &Ctx,
    plan: Uuid,
    old_keys: &Keyring,
    new_key: &EpochKey,
    first_use: Option<&str>,
) -> Result<Resealed, String> {
    check_sealing_key(ctx, plan, new_key, first_use).await?;
    let mut done = Resealed::default();
    let mut cursor: Option<Uuid> = None;
    let mut too_large: Vec<Uuid> = Vec::new();
    let mut max_request_bytes = 0;
    // Before anything can refuse the run: these are open now, and whether the
    // claims still sealed could be sealed again does not change that.
    let finished = seal_plan(ctx, plan, new_key, true).await?;
    finished.refuse_too_large()?;
    done.finished = finished.committed;
    loop {
        let path = manifest_path(
            plan,
            "unseal-manifest",
            cursor,
            &format!("limit={RESEAL_PAGE}"),
        );
        let page: UnsealManifest = ctx.get(&path).await?;
        if let Some(reason) = &page.seal_refusal {
            return Err(format!(
                "the server would not seal these claims again, so none of them was opened: \
                 {reason}. {} claim(s) were re-sealed before this",
                done.resealed
            ));
        }
        let active = page.active_epoch.ok_or(
            "the target group has no active key epoch to re-seal under; nothing was opened",
        )?;
        if active != new_key.epoch_i32()? {
            return Err(format!(
                "the group's active epoch is now {active}, and the new key is for epoch {}; no \
                 claim was left open by this run. {} claim(s) were re-sealed before this",
                new_key.epoch, done.resealed
            ));
        }
        let stale: Vec<&UnsealManifestEntry> =
            page.items.iter().filter(|i| i.epoch != active).collect();
        done.already_current += page.items.len() - stale.len();
        if !stale.is_empty() {
            let opened = open_items(old_keys, &stale)?;
            let pads = stale
                .iter()
                .map(|i| Ok((i.claim_id, pad_bucket(i.pad_to)?)))
                .collect::<Result<HashMap<_, _>, String>>()?;
            let split = split_by_size(opened, page.max_request_bytes, Some((new_key, &pads)))?;
            too_large.extend(split.too_large);
            max_request_bytes = page.max_request_bytes;
            let mut commits = split.commits;
            commits.reverse();
            while let Some(items) = commits.pop() {
                let mut body = UnsealCommitRequest {
                    reseal: true,
                    items,
                };
                match reseal_commit(ctx, plan, new_key, &body).await? {
                    Some(resealed) => done.resealed += resealed,
                    // Refused whole. Halved until the claim that is too large
                    // is alone, so the others are still re-sealed.
                    None if body.items.len() == 1 => too_large.push(body.items[0].claim_id),
                    None => {
                        let rest = body.items.split_off(body.items.len() / 2);
                        commits.push(rest);
                        commits.push(body.items);
                    }
                }
            }
        }

        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }

    let end: UnsealManifest = ctx
        .get(&manifest_path(plan, "unseal-manifest", None, "limit=1"))
        .await?;
    if !end.left_open.is_empty() {
        return Err(format!(
            "re-sealed {} claim(s), but {} that an earlier re-seal of this plan opened are still \
             in plaintext on the server and the group still owns them: {}. Run the re-seal again",
            done.resealed,
            end.left_open.len(),
            listed(&end.left_open)
        ));
    }
    if !too_large.is_empty() {
        return Err(format!(
            "re-sealed {} claim(s); {}",
            done.resealed,
            too_large_message(
                &too_large,
                max_request_bytes,
                "were not opened: they are still sealed under their older epoch"
            )
        ));
    }
    Ok(done)
}

/// Open the claims of one commit and seal them again. `None` when the server
/// refused the first half for its size, which opened nothing.
async fn reseal_commit(
    ctx: &Ctx,
    plan: Uuid,
    new_key: &EpochKey,
    body: &UnsealCommitRequest,
) -> Result<Option<usize>, String> {
    let opened = body.items.len();
    // From this request on, an error leaves the claims possibly open: a
    // response can be lost after the server has applied the commit.
    let unsealed = match post_unseal(ctx, plan, body).await {
        Err(e) if refused_for_size(&e) => return Ok(None),
        other => other,
    };
    let resealed = async {
        unsealed?;
        seal_plan(ctx, plan, new_key, true).await
    };
    let sealed = resealed.await.map_err(|e| {
        format!(
            "{e}. Up to {opened} claim(s) of this plan may now be in plaintext on the \
             server, readable by the group: run the re-seal again to seal them, with the \
             active epoch's key as the new one"
        )
    })?;
    sealed.refuse_too_large()?;
    let left: Vec<&Uuid> = body
        .items
        .iter()
        .map(|i| &i.claim_id)
        .filter(|id| !sealed.claims.contains(id))
        .collect();
    if !left.is_empty() {
        return Err(format!(
            "{} of the {opened} claim(s) just opened were not sealed again and are in \
             plaintext on the server: {}. The server no longer serves them to this plan. A \
             claim another group owns now is that group's to seal; run the re-seal again \
             for the others",
            left.len(),
            listed(left)
        ));
    }
    Ok(Some(sealed.committed))
}

/// Seal every page of a plan, or with `reseal_opened_only` just the claims a
/// re-seal opened. A page the server serves for another epoch than the key's is
/// refused before anything is encrypted.
///
/// # A commit is never larger than the server reads
///
/// A page whose ciphertext would not fit is read again with a smaller `limit`,
/// because its digest covers exactly the claims it served. A claim that does not
/// fit alone is passed over and named in the result, and so is, on a first seal,
/// one whose text could not be sent back whole to open it.
async fn seal_plan(
    ctx: &Ctx,
    plan: Uuid,
    key: &EpochKey,
    reseal_opened_only: bool,
) -> Result<Sealed, String> {
    let mut cursor: Option<Uuid> = None;
    let mut limit: Option<usize> = None;
    let mut done = Sealed::default();
    let epoch = key.epoch;
    let epoch_key = derive_epoch_key(&key.base_key, epoch);

    loop {
        let query: Vec<String> = reseal_opened_only
            .then(|| "reseal_opened_only=true".to_string())
            .into_iter()
            .chain(limit.map(|n| format!("limit={n}")))
            .collect();
        let path = manifest_path(plan, "seal-manifest", cursor, &query.join("&"));
        let page: SealManifest = ctx.get(&path).await?;
        done.max_request_bytes = page.max_request_bytes;
        let Some(first) = page.items.first().map(|i| i.claim_id) else {
            break;
        };
        if page.epoch != key.epoch_i32()? {
            return Err(format!(
                "the group's active epoch is {}, and the key given is for epoch {epoch}; this page \
                 was not sealed",
                page.epoch
            ));
        }
        let pad_to = pad_bucket(page.pad_to)?;
        let room = room_for_items(page.max_request_bytes);

        let mut items = Vec::with_capacity(page.items.len());
        let mut used = 0;
        for item in &page.items {
            // On a first seal only: what is open already has to be sealed.
            if !reseal_opened_only && wire_bytes(item)? + ENVELOPE_BYTES > room {
                break;
            }
            let entry = seal_entry(&item.text(), &epoch_key, epoch, pad_to)?;
            used += wire_bytes(&entry)?;
            if used > room || !entry.ciphertexts_are_storable() {
                break;
            }
            items.push(entry);
        }
        if items.is_empty() {
            done.too_large.push(first);
            cursor = Some(first);
            continue;
        }
        if items.len() < page.items.len() {
            limit = Some(items.len());
            continue;
        }

        let posted: Vec<Uuid> = items.iter().map(|i| i.claim_id).collect();
        let resp: Result<CommitResponse, String> = ctx
            .post(
                &format!("/api/v1/admin/privatization/plans/{plan}/seal-commit"),
                &SealCommitRequest {
                    manifest_digest: page.manifest_digest,
                    epoch: key.epoch_i32()?,
                    items,
                },
            )
            .await;
        let resp = match resp {
            // Something on the way reads less than the server says it does.
            Err(e) if refused_for_size(&e) => {
                if posted.len() == 1 {
                    done.too_large.push(first);
                    cursor = Some(first);
                } else {
                    limit = Some(posted.len() / 2);
                }
                continue;
            }
            other => other?,
        };
        done.committed += resp.committed;
        done.already += resp.already_done;
        done.claims.extend(posted);
        limit = limit.map(|n| (n * 2).min(MANIFEST_PAGE));

        // The cursor advances even when the whole page was `already_done`, so a
        // re-run walks to the end instead of looping on the first page.
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok(done)
}

/// One claim's text, as either manifest or an opened entry holds it.
struct ClaimText<'a> {
    claim_id: Uuid,
    content: &'a str,
    labels: &'a [String],
    properties: &'a serde_json::Value,
    versions: &'a [ManifestVersion],
    evidence: &'a [ManifestEvidence],
}

impl SealManifestEntry {
    fn text(&self) -> ClaimText<'_> {
        ClaimText {
            claim_id: self.claim_id,
            content: &self.content,
            labels: &self.labels,
            properties: &self.properties,
            versions: &self.versions,
            evidence: &self.evidence,
        }
    }
}

impl UnsealCommitEntry {
    fn text(&self) -> ClaimText<'_> {
        ClaimText {
            claim_id: self.claim_id,
            content: &self.content,
            labels: &self.labels,
            properties: &self.properties,
            versions: &self.versions,
            evidence: &self.evidence,
        }
    }
}

impl SealCommitEntry {
    /// Whether each ciphertext is one [`EncryptedPayload::from_bytes`] accepts,
    /// which the server and every later reader go through.
    fn ciphertexts_are_storable(&self) -> bool {
        [
            &self.content_ct_b64,
            &self.labels_ct_b64,
            &self.properties_ct_b64,
        ]
        .into_iter()
        .chain(self.versions.iter().map(|v| &v.ct_b64))
        .chain(
            self.evidence
                .iter()
                .flat_map(|e| [&e.ct_b64, &e.props_ct_b64]),
        )
        .all(|ct| ct.len() / 4 * 3 <= EncryptedPayload::MAX_BYTES)
    }
}

/// Encrypt one claim's whole text under `epoch_key`.
fn seal_entry(
    text: &ClaimText<'_>,
    epoch_key: &[u8; 32],
    epoch: u32,
    pad_to: u32,
) -> Result<SealCommitEntry, String> {
    let id = text.claim_id;
    let content_ct = seal_field(
        text.content.as_bytes(),
        epoch_key,
        id,
        epoch,
        FieldTag::Content,
        pad_to,
    )?;
    Ok(SealCommitEntry {
        claim_id: id,
        content_hash_b64: b64(blake3::hash(&content_ct).as_bytes()),
        content_ct_b64: b64(&content_ct),
        labels_ct_b64: b64(&seal_json(
            &text.labels,
            epoch_key,
            id,
            epoch,
            FieldTag::Labels,
            pad_to,
        )?),
        properties_ct_b64: b64(&seal_json(
            text.properties,
            epoch_key,
            id,
            epoch,
            FieldTag::Properties,
            pad_to,
        )?),
        versions: text
            .versions
            .iter()
            .map(|v| {
                Ok(CommitVersion {
                    id: v.id,
                    ct_b64: b64(&seal_field(
                        v.content.as_bytes(),
                        epoch_key,
                        v.id,
                        epoch,
                        FieldTag::VersionContent,
                        pad_to,
                    )?),
                })
            })
            .collect::<Result<Vec<_>, String>>()?,
        evidence: text
            .evidence
            .iter()
            .map(|e| {
                Ok(CommitEvidence {
                    id: e.id,
                    // The NULLABILITY rides inside the plaintext. See
                    // the module doc.
                    ct_b64: b64(&seal_json(
                        &e.raw_content,
                        epoch_key,
                        e.id,
                        epoch,
                        FieldTag::EvidenceContent,
                        pad_to,
                    )?),
                    props_ct_b64: b64(&seal_json(
                        &e.properties,
                        epoch_key,
                        e.id,
                        epoch,
                        FieldTag::EvidenceProperties,
                        pad_to,
                    )?),
                })
            })
            .collect::<Result<Vec<_>, String>>()?,
    })
}

/// Opened entries in commits the server reads, in order.
#[derive(Default)]
struct Commits {
    commits: Vec<Vec<UnsealCommitEntry>>,
    /// Entries no commit holds. Nothing was posted for them.
    too_large: Vec<Uuid>,
}

/// Split `entries` by size. With `again`, the key and the padding bucket of each
/// claim's next seal, an entry whose seal would not fit is not opened either.
fn split_by_size(
    entries: Vec<UnsealCommitEntry>,
    max_request_bytes: usize,
    again: Option<(&EpochKey, &HashMap<Uuid, u32>)>,
) -> Result<Commits, String> {
    let room = room_for_items(max_request_bytes);
    let next_key = again.map(|(key, _)| derive_epoch_key(&key.base_key, key.epoch));
    let mut out = Commits::default();
    let mut used = 0;
    for entry in entries {
        let bytes = wire_bytes(&entry)?;
        let mut fits = bytes <= room;
        if let (true, Some((key, pads)), Some(epoch_key)) = (fits, again, &next_key) {
            let pad_to = *pads
                .get(&entry.claim_id)
                .ok_or_else(|| format!("claim {} was not on the page", entry.claim_id))?;
            let sealed = seal_entry(&entry.text(), epoch_key, key.epoch, pad_to)?;
            fits = wire_bytes(&sealed)? <= room && sealed.ciphertexts_are_storable();
        }
        if !fits {
            out.too_large.push(entry.claim_id);
            continue;
        }
        match out.commits.last_mut() {
            Some(last) if used + bytes <= room => {
                used += bytes;
                last.push(entry);
            }
            _ => {
                used = bytes;
                out.commits.push(vec![entry]);
            }
        }
    }
    Ok(out)
}

/// Unseal every page of a plan.
async fn unseal_plan(ctx: &Ctx, plan: Uuid, keys: &Keyring) -> Result<(usize, usize), String> {
    let mut cursor: Option<Uuid> = None;
    let (mut committed, mut already) = (0usize, 0usize);
    let mut too_large = Vec::new();
    let mut max_request_bytes = 0;

    loop {
        let path = manifest_path(plan, "unseal-manifest", cursor, "");
        let page: UnsealManifest = ctx.get(&path).await?;
        max_request_bytes = page.max_request_bytes.max(max_request_bytes);
        if page.items.is_empty() {
            break;
        }

        let opened = open_items(keys, &page.items.iter().collect::<Vec<_>>())?;
        let split = split_by_size(opened, page.max_request_bytes, None)?;
        too_large.extend(split.too_large);
        for items in split.commits {
            let body = UnsealCommitRequest {
                reseal: false,
                items,
            };
            let resp = post_unseal(ctx, plan, &body).await?;
            committed += resp.committed;
            already += resp.already_done;
        }

        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    if !too_large.is_empty() {
        return Err(format!(
            "unsealed {committed} claim(s); {}",
            too_large_message(&too_large, max_request_bytes, "are still sealed")
        ));
    }
    Ok((committed, already))
}

/// Decrypt `entries` into the commit items that restore them. Asks the server nothing.
fn open_items(
    keys: &Keyring,
    entries: &[&UnsealManifestEntry],
) -> Result<Vec<UnsealCommitEntry>, String> {
    let missing: BTreeSet<i32> = entries
        .iter()
        .map(|i| i.epoch)
        .filter(|e| !u32::try_from(*e).is_ok_and(|e| keys.contains_key(&e)))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "this page holds claims sealed at epoch(s) {}, and no key was given for them; none of \
             it was opened",
            missing
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let mut items = Vec::with_capacity(entries.len());
    for item in entries {
        // THE ROW'S OWN EPOCH, not the group's active one. A rotation
        // retires an epoch without re-encrypting anything, so a sealed row
        // outlives the epoch it was sealed under and deriving from the
        // active epoch would fail the GCM tag on every row.
        let epoch = u32::try_from(item.epoch)
            .map_err(|_| format!("claim {} reports a negative epoch", item.claim_id))?;
        let pad_to = pad_bucket(item.pad_to)?;
        let epoch_key = derive_epoch_key(&keys[&epoch], epoch);

        let content = String::from_utf8(open_field(
            &item.content_ct_b64,
            &epoch_key,
            item.claim_id,
            epoch,
            FieldTag::Content,
            pad_to,
        )?)
        .map_err(|e| format!("claim {}: content is not UTF-8: {e}", item.claim_id))?;

        let labels: Vec<String> = match &item.labels_ct_b64 {
            Some(ct) => open_json(
                ct,
                &epoch_key,
                item.claim_id,
                epoch,
                FieldTag::Labels,
                pad_to,
            )?,
            None => Vec::new(),
        };
        let properties: serde_json::Value = match &item.properties_ct_b64 {
            Some(ct) => open_json(
                ct,
                &epoch_key,
                item.claim_id,
                epoch,
                FieldTag::Properties,
                pad_to,
            )?,
            None => serde_json::json!({}),
        };

        let mut versions = Vec::with_capacity(item.versions.len());
        for v in &item.versions {
            versions.push(ManifestVersion {
                id: v.id,
                content: String::from_utf8(open_field(
                    &v.ct_b64,
                    &epoch_key,
                    v.id,
                    epoch,
                    FieldTag::VersionContent,
                    pad_to,
                )?)
                .map_err(|e| format!("version {}: content is not UTF-8: {e}", v.id))?,
            });
        }

        let mut evidence = Vec::with_capacity(item.evidence.len());
        for e in &item.evidence {
            evidence.push(ManifestEvidence {
                id: e.id,
                raw_content: open_json(
                    &e.ct_b64,
                    &epoch_key,
                    e.id,
                    epoch,
                    FieldTag::EvidenceContent,
                    pad_to,
                )?,
                properties: open_json(
                    &e.props_ct_b64,
                    &epoch_key,
                    e.id,
                    epoch,
                    FieldTag::EvidenceProperties,
                    pad_to,
                )?,
            });
        }

        items.push(UnsealCommitEntry {
            content_hash_b64: b64(blake3::hash(content.as_bytes()).as_bytes()),
            claim_id: item.claim_id,
            epoch: item.epoch,
            ciphertext_digest: item.ciphertext_digest.clone(),
            content,
            labels,
            properties,
            versions,
            evidence,
        });
    }

    Ok(items)
}

/// Post one unseal-commit.
async fn post_unseal(
    ctx: &Ctx,
    plan: Uuid,
    body: &UnsealCommitRequest,
) -> Result<CommitResponse, String> {
    ctx.post(
        &format!("/api/v1/admin/privatization/plans/{plan}/unseal-commit"),
        body,
    )
    .await
}

// ---------------------------------------------------------------------------
// Crypto helpers. Padding then encryption, in that order, always.
// ---------------------------------------------------------------------------

/// Pad and encrypt one field.
fn seal_field(
    plaintext: &[u8],
    epoch_key: &[u8; 32],
    entity_id: Uuid,
    epoch: u32,
    field: FieldTag,
    pad_to: u32,
) -> Result<Vec<u8>, String> {
    let padded = pad(plaintext, pad_to).map_err(|e| format!("padding {field:?}: {e}"))?;
    Ok(encrypt_content(&padded, epoch_key, entity_id, epoch, field)
        .map_err(|e| format!("encrypting {field:?} for {entity_id}: {e}"))?
        .to_bytes())
}

/// [`seal_field`] over a value's JSON encoding.
fn seal_json<T: Serialize>(
    value: &T,
    epoch_key: &[u8; 32],
    entity_id: Uuid,
    epoch: u32,
    field: FieldTag,
    pad_to: u32,
) -> Result<Vec<u8>, String> {
    let json = serde_json::to_vec(value).map_err(|e| format!("encoding {field:?}: {e}"))?;
    seal_field(&json, epoch_key, entity_id, epoch, field, pad_to)
}

/// Decrypt and unpad one field.
fn open_field(
    ct_b64: &str,
    epoch_key: &[u8; 32],
    entity_id: Uuid,
    epoch: u32,
    field: FieldTag,
    pad_to: u32,
) -> Result<Vec<u8>, String> {
    let padded = open_sealed(ct_b64, epoch_key, entity_id, epoch, field)?;
    unpad(&padded, pad_to).map_err(|e| format!("unpadding {field:?} for {entity_id}: {e}"))
}

/// Decrypt one field and leave its padding on.
fn open_sealed(
    ct_b64: &str,
    epoch_key: &[u8; 32],
    entity_id: Uuid,
    epoch: u32,
    field: FieldTag,
) -> Result<Vec<u8>, String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(ct_b64)
        .map_err(|e| format!("{field:?} for {entity_id} is not base64: {e}"))?;
    let payload = EncryptedPayload::from_bytes(&bytes)
        .map_err(|e| format!("{field:?} for {entity_id} is malformed: {e}"))?;
    decrypt_content(&payload, epoch_key, entity_id, epoch, field).map_err(|e| {
        format!(
            "decrypting {field:?} for {entity_id} at epoch {epoch} failed: {e}. A wrong base key, \
             a wrong epoch or a tampered row all land here"
        )
    })
}

/// [`open_field`] parsed back out of JSON.
fn open_json<T: serde::de::DeserializeOwned>(
    ct_b64: &str,
    epoch_key: &[u8; 32],
    entity_id: Uuid,
    epoch: u32,
    field: FieldTag,
    pad_to: u32,
) -> Result<T, String> {
    let bytes = open_field(ct_b64, epoch_key, entity_id, epoch, field, pad_to)?;
    serde_json::from_slice(&bytes).map_err(|e| format!("decoding {field:?} for {entity_id}: {e}"))
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// `query` is appended as it is; empty adds nothing.
fn manifest_path(plan: Uuid, endpoint: &str, cursor: Option<Uuid>, query: &str) -> String {
    let cursor = cursor.map(|c| format!("cursor={c}"));
    let params: Vec<&str> = cursor
        .as_deref()
        .into_iter()
        .chain((!query.is_empty()).then_some(query))
        .collect();
    let path = format!("/api/v1/admin/privatization/plans/{plan}/{endpoint}");
    if params.is_empty() {
        path
    } else {
        format!("{path}?{}", params.join("&"))
    }
}

/// Validate the server's `pad_to` against the buckets the schema admits.
///
/// The server is the authority on which bucket a plan uses, but a bucket
/// outside the admitted set means client and server disagree about the padding
/// scheme, and the failure mode of guessing is a ciphertext the server refuses
/// after the plaintext has already been on the wire.
fn pad_bucket(pad_to: i32) -> Result<u32, String> {
    let value = u32::try_from(pad_to).map_err(|_| format!("negative pad_to: {pad_to}"))?;
    if !PAD_BUCKETS.contains(&value) {
        return Err(format!(
            "the server reported pad_to={pad_to}, which is not one of {PAD_BUCKETS:?}"
        ));
    }
    Ok(value)
}

/// A base key and the epoch it belongs to.
struct EpochKey {
    epoch: u32,
    base_key: [u8; 32],
}

impl EpochKey {
    /// The epoch as the API writes it.
    fn epoch_i32(&self) -> Result<i32, String> {
        i32::try_from(self.epoch).map_err(|_| format!("epoch {} is out of range", self.epoch))
    }
}

/// The key options, without `-hex`, whose value was typed on the command line.
/// One from the option's variable is not: that is not in the process list.
fn keys_on_the_command_line(matches: &ArgMatches) -> Vec<&'static str> {
    let Some((_, given)) = matches.subcommand() else {
        return Vec::new();
    };
    ["base-key", "old-base-key", "new-base-key"]
        .into_iter()
        .filter(|flag| {
            let id = format!("{}_hex", flag.replace('-', "_"));
            given.ids().any(|known| known.as_str() == id)
                && given.value_source(&id) == Some(ValueSource::CommandLine)
        })
        .collect()
}

/// Refuse two keys from standard input, which holds one.
fn one_reads_stdin<'a>(files: impl IntoIterator<Item = &'a String>) -> Result<(), String> {
    let from_stdin = files
        .into_iter()
        .filter(|f| {
            f.split_once('=')
                .is_some_and(|(_, path)| is_stdin(Path::new(path)))
        })
        .count();
    if from_stdin > 1 {
        return Err(
            "two keys cannot both read standard input; give all but one a file".to_string(),
        );
    }
    Ok(())
}

/// The base keys that open content, by epoch.
type Keyring = BTreeMap<u32, [u8; 32]>;

/// Read the one key content is sealed under, from `--<flag>-hex` or
/// `--<flag>-file`.
fn sealing_key(flag: &str, hex_arg: Option<&str>, file: Option<&str>) -> Result<EpochKey, String> {
    match (hex_arg, file) {
        (Some(h), None) => key_from_hex(flag, h),
        (None, Some(f)) => key_from_file(flag, f),
        (None, None) => Err(no_key(flag)),
        (Some(_), Some(_)) => Err(format!(
            "give the base key once: --{flag}-hex or --{flag}-file"
        )),
    }
}

/// Read every key given to open content with.
fn opening_keys(flag: &str, hex_args: &[String], files: &[String]) -> Result<Keyring, String> {
    let mut keys = Keyring::new();
    let given = hex_args
        .iter()
        .map(|h| key_from_hex(flag, h))
        .chain(files.iter().map(|f| key_from_file(flag, f)));
    for key in given {
        let EpochKey { epoch, base_key } = key?;
        if keys.insert(epoch, base_key).is_some_and(|k| k != base_key) {
            return Err(format!(
                "two different base keys were given for epoch {epoch}"
            ));
        }
    }
    if keys.is_empty() {
        return Err(no_key(flag));
    }
    Ok(keys)
}

fn no_key(flag: &str) -> String {
    format!(
        "supply the group base key and its epoch with --{flag}-file EPOCH=PATH, or EPOCH=- for \
         standard input. The server does not have it and cannot supply it"
    )
}

fn key_from_hex(flag: &str, arg: &str) -> Result<EpochKey, String> {
    let (epoch, hex_str) = split_epoch(&format!("--{flag}-hex"), "HEX", arg)?;
    Ok(EpochKey {
        epoch,
        base_key: parse_base_key(&format!("--{flag}-hex"), hex_str)?,
    })
}

fn key_from_file(flag: &str, arg: &str) -> Result<EpochKey, String> {
    let flag = format!("--{flag}-file");
    let (epoch, path) = split_epoch(&flag, "PATH", arg)?;
    // The path is not repeated: a key given to the wrong flag arrives here as one.
    let path = Path::new(path);
    let contents = read_key_file(PROGRAM, &flag, path).map_err(|e| {
        if is_stdin(path) {
            format!("reading {flag} from standard input: {e}")
        } else {
            format!("the file {flag} names could not be read: {e}")
        }
    })?;
    Ok(EpochKey {
        epoch,
        base_key: parse_base_key(&flag, &contents)?,
    })
}

/// Split `EPOCH=REST`. The message never repeats the argument, which may be a key.
fn split_epoch<'a>(flag: &str, rest: &str, arg: &'a str) -> Result<(u32, &'a str), String> {
    arg.split_once('=')
        .and_then(|(epoch, value)| Some((epoch.trim().parse::<u32>().ok()?, value)))
        .filter(|(epoch, _)| i32::try_from(*epoch).is_ok())
        .ok_or_else(|| {
            format!(
                "{flag} (or its variable) takes EPOCH={rest}, the epoch number the key belongs to \
                 first: `epigraph-group` prints it with the key"
            )
        })
}

/// The hex error is dropped: it quotes a character of what may be a key.
fn parse_base_key(flag: &str, hex_str: &str) -> Result<[u8; 32], String> {
    let bytes =
        hex::decode(hex_str.trim()).map_err(|_| format!("the base key {flag} gives is not hex"))?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
        format!(
            "the base key {flag} gives must be 32 bytes (64 hex chars), got {}",
            bytes.len()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_field_round_trips_through_pad_encrypt_decrypt_unpad() {
        // The property the whole binary rests on, asserted without a server:
        // what `seal_field` produces is what `open_field` recovers, and the
        // padding is invisible on both sides.
        let key = [3u8; 32];
        let id = Uuid::new_v4();
        let ct = seal_field(b"confidential", &key, id, 7, FieldTag::Content, 256).unwrap();
        assert_eq!(ct.len() % 256, 0, "the stored blob lands on the bucket");
        let recovered = open_field(&b64(&ct), &key, id, 7, FieldTag::Content, 256).unwrap();
        assert_eq!(recovered, b"confidential");
    }

    #[test]
    fn an_evidence_null_survives_the_round_trip_as_a_null() {
        // `evidence.raw_content` is NULLABLE, and a ciphertext of the empty
        // string could not distinguish NULL from "". The JSON encoding is what
        // keeps them apart.
        let key = [4u8; 32];
        let id = Uuid::new_v4();
        for original in [None, Some(String::new()), Some("text".to_string())] {
            let ct = seal_json(&original, &key, id, 0, FieldTag::EvidenceContent, 256).unwrap();
            let back: Option<String> =
                open_json(&b64(&ct), &key, id, 0, FieldTag::EvidenceContent, 256).unwrap();
            assert_eq!(back, original);
        }
    }

    #[test]
    fn a_field_tag_cannot_be_transplanted_into_another_field() {
        // The AAD binds the tag, so a `content` ciphertext offered as `labels`
        // fails the GCM tag rather than decrypting into the wrong column.
        let key = [5u8; 32];
        let id = Uuid::new_v4();
        let ct = seal_field(b"x", &key, id, 0, FieldTag::Content, 256).unwrap();
        assert!(open_field(&b64(&ct), &key, id, 0, FieldTag::Labels, 256).is_err());
        assert!(open_field(&b64(&ct), &key, id, 1, FieldTag::Content, 256).is_err());
        assert!(open_field(&b64(&ct), &key, Uuid::new_v4(), 0, FieldTag::Content, 256).is_err());
    }

    #[test]
    fn a_pad_bucket_the_schema_does_not_admit_is_refused() {
        assert!(pad_bucket(512).is_err());
        assert!(pad_bucket(-1).is_err());
        assert_eq!(pad_bucket(4096).unwrap(), 4096);
    }

    #[test]
    fn the_base_key_must_be_thirty_two_bytes() {
        assert!(parse_base_key("--base-key-hex", "00").is_err());
        assert!(parse_base_key("--base-key-hex", "zz").is_err());
        assert_eq!(
            parse_base_key("--base-key-hex", &"ab".repeat(32))
                .unwrap()
                .len(),
            32
        );
    }

    #[test]
    fn a_base_key_is_read_with_its_epoch_from_a_flag_or_a_file() {
        let path = std::env::temp_dir().join(format!("privatize-key-{}", Uuid::new_v4()));
        std::fs::write(&path, format!("{}\n", "cd".repeat(32))).unwrap();
        let file = format!("4={}", path.display());
        let hex = format!("3={}", "ab".repeat(32));

        let key = sealing_key("base-key", None, Some(&file)).ok().unwrap();
        assert_eq!((key.epoch, key.base_key), (4, [0xcd; 32]));
        let key = sealing_key("base-key", Some(&hex), None).ok().unwrap();
        assert_eq!((key.epoch, key.base_key), (3, [0xab; 32]));
        let missing = sealing_key("base-key", None, None).err().unwrap();
        assert!(
            missing.contains("--base-key-file") && !missing.contains("--base-key-hex"),
            "{missing}"
        );
        assert!(sealing_key("base-key", Some(&hex), Some(&file)).is_err());

        // Several, from both; one epoch has one key.
        let keys = opening_keys(
            "old-base-key",
            std::slice::from_ref(&hex),
            std::slice::from_ref(&file),
        )
        .unwrap();
        assert_eq!(
            keys,
            Keyring::from([(3, [0xab; 32]), (4, [0xcd; 32])]),
            "each key at its own epoch"
        );
        let other = format!("3={}", "ef".repeat(32));
        let err = opening_keys("old-base-key", &[hex.clone(), other], &[]).unwrap_err();
        assert!(err.contains("epoch 3"), "{err}");
        assert!(opening_keys("old-base-key", &[hex.clone(), hex], &[]).is_ok());
        assert!(opening_keys("old-base-key", &[], &[]).is_err());
        std::fs::remove_file(&path).unwrap();
    }

    /// A key without its epoch is refused, and the message does not repeat it.
    #[test]
    fn a_key_given_without_its_epoch_is_refused_unprinted() {
        let bare = "ab".repeat(32);
        for arg in [bare.clone(), format!("x={bare}"), format!("-1={bare}")] {
            let err = sealing_key("base-key", Some(&arg), None).err().unwrap();
            assert!(err.contains("EPOCH=HEX"), "{err}");
            assert!(!err.contains("abab"), "{err}");
        }
    }

    /// Whatever is given where a key or its file belongs, the message names the
    /// flag and repeats nothing of it.
    #[test]
    fn a_key_argument_that_cannot_be_read_is_not_repeated() {
        let key = "ab".repeat(32);
        let path = std::env::temp_dir().join(format!("privatize-bad-{}", Uuid::new_v4()));
        std::fs::write(&path, format!("{key}QQ")).unwrap();
        let in_file = sealing_key("base-key", None, Some(&format!("3={}", path.display())));
        std::fs::remove_file(&path).unwrap();
        for (flag, err) in [
            ("--base-key-file", in_file),
            (
                "--base-key-file",
                sealing_key("base-key", None, Some(&format!("3={key}"))),
            ),
            (
                "--base-key-hex",
                sealing_key("base-key", Some(&format!("3={key}QQ")), None),
            ),
            (
                "--base-key-hex",
                sealing_key("base-key", Some(&format!("3={key}ab")), None),
            ),
        ] {
            let err = err.err().expect("not a key");
            assert!(err.contains(flag), "{err}");
            for part in ["abab", "'Q'", "privatize-bad"] {
                assert!(!err.contains(part), "{err}");
            }
        }
    }

    #[test]
    fn reseal_takes_each_key_from_a_file() {
        let plan = Uuid::nil().to_string();
        let common = [
            "epigraph-privatize",
            "--api",
            "http://localhost",
            "--token",
            "t",
            "reseal",
            "--plan",
            &plan,
        ];
        let cli = Cli::try_parse_from(common.iter().copied().chain([
            "--old-base-key-file",
            "0=/older",
            "--old-base-key-file",
            "1=/old",
            "--new-base-key-file",
            "2=/new",
        ]))
        .expect("every key from a file");
        let Command::Reseal {
            old_base_key_file,
            new_base_key_file,
            ..
        } = cli.command
        else {
            panic!("not a reseal");
        };
        assert_eq!(old_base_key_file, ["0=/older", "1=/old"]);
        assert_eq!(new_base_key_file.as_deref(), Some("2=/new"));
        let both = Cli::try_parse_from(common.iter().copied().chain([
            "--new-base-key-hex",
            "2=ab",
            "--new-base-key-file",
            "2=/k",
        ]));
        assert_eq!(
            both.map(|_| ()).unwrap_err().kind(),
            clap::error::ErrorKind::ArgumentConflict,
            "the new key given twice"
        );
    }

    // -----------------------------------------------------------------------
    // The re-seal, against a server that holds one plan.
    // -----------------------------------------------------------------------

    const OLD: [u8; 32] = [1; 32];
    const NEW: [u8; 32] = [2; 32];

    fn old_keys() -> Keyring {
        Keyring::from([(0, OLD)])
    }

    fn new_key() -> EpochKey {
        EpochKey {
            epoch: 1,
            base_key: NEW,
        }
    }

    /// `reseal_plan` from epoch 0 to epoch 1, with the new key's fingerprint given.
    async fn reseal(ctx: &Ctx) -> Result<Resealed, String> {
        let name = base_key_fingerprint(&NEW, 1);
        reseal_plan(ctx, Uuid::nil(), &old_keys(), &new_key(), Some(&name)).await
    }

    /// One claim as the fake server holds it: its text, or its ciphertext and
    /// the epoch that made it.
    #[derive(Clone)]
    enum Held {
        Open(String),
        Sealed { epoch: i32, ct_b64: String },
    }

    /// The half of the server a re-seal talks to.
    #[derive(Default)]
    struct Plan {
        claims: std::collections::BTreeMap<Uuid, Held>,
        active_epoch: i32,
        refusal: Option<String>,
        /// Refuse the n-th seal-commit from now (0 = the next), once.
        fail_seal_in: Option<usize>,
        /// Claims another group owns once they are open: neither manifest says
        /// anything of them.
        moved: BTreeSet<Uuid>,
        /// Claims the seal manifest leaves out once they are open, while the
        /// unseal manifest still counts them as left open.
        withheld: BTreeSet<Uuid>,
        /// The most claims that were in plaintext at one time.
        most_open: usize,
        unseal_commits: usize,
        /// The request limit both manifests name, or none.
        max_request_bytes: Option<usize>,
        /// Refuse an unseal-commit that names one of these, for its size.
        too_large: BTreeSet<Uuid>,
        /// Make this the active epoch right after the next unseal-commit.
        rotate_after_unseal: Option<i32>,
    }

    impl Plan {
        fn open(&self) -> usize {
            self.claims
                .values()
                .filter(|h| matches!(h, Held::Open(_)))
                .count()
        }
    }

    type Shared = std::sync::Arc<std::sync::Mutex<Plan>>;
    type Params = axum::extract::Query<std::collections::HashMap<String, String>>;

    fn page_of(q: &Params, matching: Vec<Uuid>, default: usize) -> (Vec<Uuid>, Option<Uuid>) {
        let after = q.get("cursor").map(|c| c.parse::<Uuid>().unwrap());
        let limit = q.get("limit").map_or(default, |l| l.parse().unwrap());
        let ids: Vec<Uuid> = matching
            .into_iter()
            .filter(|id| after.is_none_or(|a| *id > a))
            .take(limit)
            .collect();
        let next = (ids.len() == limit).then(|| *ids.last().unwrap());
        (ids, next)
    }

    async fn seal_manifest(
        axum::extract::State(plan): axum::extract::State<Shared>,
        q: Params,
    ) -> axum::Json<serde_json::Value> {
        let plan = plan.lock().unwrap();
        assert_eq!(
            q.get("reseal_opened_only").map(String::as_str),
            Some("true"),
            "a re-seal reads only the claims it opened"
        );
        let open = |h: &Held| match h {
            Held::Open(text) => Some(text.clone()),
            Held::Sealed { .. } => None,
        };
        let matching = plan
            .claims
            .iter()
            .filter(|(id, h)| {
                open(h).is_some() && !plan.moved.contains(*id) && !plan.withheld.contains(*id)
            })
            .map(|(id, _)| *id)
            .collect();
        let (ids, next) = page_of(&q, matching, 100);
        axum::Json(serde_json::json!({
            "max_request_bytes": plan.max_request_bytes.unwrap_or(1 << 20),
            "epoch": plan.active_epoch,
            "pad_to": 256,
            "manifest_digest": "d",
            "next_cursor": next,
            "items": ids.iter().map(|id| serde_json::json!({
                "claim_id": id,
                "content": open(&plan.claims[id]),
                "labels": [], "properties": {}, "versions": [], "evidence": [],
            })).collect::<Vec<_>>(),
        }))
    }

    async fn seal_commit(
        axum::extract::State(plan): axum::extract::State<Shared>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> Result<axum::Json<serde_json::Value>, (axum::http::StatusCode, String)> {
        let mut plan = plan.lock().unwrap();
        match plan.fail_seal_in {
            Some(0) => {
                plan.fail_seal_in = None;
                return Err((axum::http::StatusCode::CONFLICT, "stale digest".into()));
            }
            Some(n) => plan.fail_seal_in = Some(n - 1),
            None => {}
        }
        let epoch =
            i32::try_from(body["epoch"].as_i64().expect("the commit names its epoch")).unwrap();
        if epoch != plan.active_epoch {
            return Err((axum::http::StatusCode::CONFLICT, "another epoch".into()));
        }
        let items = body["items"].as_array().unwrap();
        for item in items {
            plan.claims.insert(
                item["claim_id"].as_str().unwrap().parse().unwrap(),
                Held::Sealed {
                    epoch,
                    ct_b64: item["content_ct_b64"].as_str().unwrap().to_string(),
                },
            );
        }
        Ok(axum::Json(
            serde_json::json!({"committed": items.len(), "already_done": 0}),
        ))
    }

    /// What this server names a ciphertext by: as short as a real digest, so that an
    /// unseal's entry is about as large as its text.
    fn digest_of(ct_b64: &str) -> &str {
        &ct_b64[ct_b64.len() - 24..]
    }

    async fn unseal_manifest(
        axum::extract::State(plan): axum::extract::State<Shared>,
        q: Params,
    ) -> axum::Json<serde_json::Value> {
        let plan = plan.lock().unwrap();
        let matching = plan
            .claims
            .iter()
            .filter(|(_, h)| matches!(h, Held::Sealed { .. }))
            .map(|(id, _)| *id)
            .collect();
        let (ids, next) = page_of(&q, matching, 100);
        let items: Vec<_> = ids
            .iter()
            .map(|id| {
                let Held::Sealed { epoch, ct_b64 } = &plan.claims[id] else {
                    unreachable!("filtered above");
                };
                serde_json::json!({
                    "claim_id": id, "epoch": epoch, "pad_to": 256,
                    "ciphertext_digest": digest_of(ct_b64),
                    "content_ct_b64": ct_b64,
                    "labels_ct_b64": null, "properties_ct_b64": null,
                    "versions": [], "evidence": [],
                })
            })
            .collect();
        axum::Json(serde_json::json!({
            "max_request_bytes": plan.max_request_bytes.unwrap_or(1 << 20),
            "next_cursor": next,
            "active_epoch": plan.active_epoch,
            "seal_refusal": plan.refusal,
            "key_check": plan.claims.iter().find_map(|(id, h)| match h {
                Held::Sealed { epoch, ct_b64 } if *epoch == plan.active_epoch => {
                    Some(serde_json::json!({"claim_id": id, "content_ct_b64": ct_b64}))
                }
                _ => None,
            }),
            "left_open": plan.claims.iter()
                .filter(|(id, h)| matches!(h, Held::Open(_)) && !plan.moved.contains(*id))
                .map(|(id, _)| id).collect::<Vec<_>>(),
            "items": items,
        }))
    }

    async fn unseal_commit(
        axum::extract::State(plan): axum::extract::State<Shared>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> Result<axum::Json<serde_json::Value>, (axum::http::StatusCode, String)> {
        let mut plan = plan.lock().unwrap();
        assert_eq!(body["reseal"], true, "a re-seal says that it is one");
        let items = body["items"].as_array().unwrap();
        if items.iter().any(|i| {
            plan.too_large
                .contains(&i["claim_id"].as_str().unwrap().parse().unwrap())
        }) {
            return Err((
                axum::http::StatusCode::CONFLICT,
                format!("{RESEAL_TOO_LARGE}a claim is too large"),
            ));
        }
        for item in items {
            let id: Uuid = item["claim_id"].as_str().unwrap().parse().unwrap();
            let Held::Sealed { epoch, ct_b64 } = &plan.claims[&id] else {
                panic!("{id} is open already");
            };
            assert_eq!(item["epoch"], *epoch, "the entry names its ciphertext");
            assert_eq!(item["ciphertext_digest"], digest_of(ct_b64));
            let text = item["content"].as_str().unwrap().to_string();
            plan.claims.insert(id, Held::Open(text));
        }
        plan.unseal_commits += 1;
        if let Some(epoch) = plan.rotate_after_unseal.take() {
            plan.active_epoch = epoch;
        }
        plan.most_open = plan.most_open.max(plan.open());
        Ok(axum::Json(
            serde_json::json!({"committed": items.len(), "already_done": 0}),
        ))
    }

    /// Serve `count` claims sealed under `OLD` at epoch 0, with epoch 1 active.
    async fn serve(count: usize) -> (Ctx, Shared) {
        let mut plan = Plan {
            active_epoch: 1,
            ..Plan::default()
        };
        let key = derive_epoch_key(&OLD, 0);
        for n in 0..count {
            let id = Uuid::new_v4();
            let text = format!("claim {n}");
            let ct = seal_field(text.as_bytes(), &key, id, 0, FieldTag::Content, 256).unwrap();
            plan.claims.insert(
                id,
                Held::Sealed {
                    epoch: 0,
                    ct_b64: b64(&ct),
                },
            );
        }
        let shared = Shared::new(std::sync::Mutex::new(plan));
        let base = "/api/v1/admin/privatization/plans/:id";
        let app = axum::Router::new()
            .route(
                &format!("{base}/seal-manifest"),
                axum::routing::get(seal_manifest),
            )
            .route(
                &format!("{base}/seal-commit"),
                axum::routing::post(seal_commit),
            )
            .route(
                &format!("{base}/unseal-manifest"),
                axum::routing::get(unseal_manifest),
            )
            .route(
                &format!("{base}/unseal-commit"),
                axum::routing::post(unseal_commit),
            )
            .with_state(shared.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctx = Ctx {
            client: reqwest::Client::new(),
            api: format!("http://{}", listener.local_addr().unwrap()),
            token: "t".to_string(),
        };
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (ctx, shared)
    }

    /// Every claim is sealed at epoch 1 and opens under `NEW` to its own text.
    fn assert_all_resealed(shared: &Shared, count: usize) {
        let plan = shared.lock().unwrap();
        let key = derive_epoch_key(&NEW, 1);
        let mut texts: Vec<String> = plan
            .claims
            .iter()
            .map(|(id, held)| {
                let Held::Sealed { epoch, ct_b64 } = held else {
                    panic!("claim {id} was left open");
                };
                assert_eq!(*epoch, 1);
                String::from_utf8(open_field(ct_b64, &key, *id, 1, FieldTag::Content, 256).unwrap())
                    .unwrap()
            })
            .collect();
        texts.sort();
        let mut want: Vec<String> = (0..count).map(|n| format!("claim {n}")).collect();
        want.sort();
        assert_eq!(texts, want);
    }

    /// The address is an argument, so no request error repeats it: not a failed
    /// connection, by either method, and not an answer that ends early.
    #[tokio::test]
    async fn a_request_error_does_not_repeat_the_server_address() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let ctx = |origin: String| Ctx {
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            api: format!("{origin}/in-the-address"),
            token: "t".to_string(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cut_short = ctx(format!("http://{}", listener.local_addr().unwrap()));
        tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut asked = Vec::new();
            while !asked.ends_with(b"\r\n\r\n") {
                asked.push(conn.read_u8().await.unwrap());
            }
            conn.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n{")
                .await
                .unwrap();
        });
        let closed = ctx("http://127.0.0.1:9".to_string());
        for (said, got) in [
            ("GET /p", closed.get::<serde_json::Value>("/p").await),
            ("POST /p", closed.post("/p", &serde_json::json!({})).await),
            ("response body", cut_short.get("/p").await),
        ] {
            let err = got.expect_err("no answer");
            assert!(err.contains(said), "{err}");
            assert!(!err.contains("in-the-address"), "{err}");
        }
    }

    #[tokio::test]
    async fn a_reseal_opens_one_page_at_a_time() {
        let count = 2 * RESEAL_PAGE + 7;
        let (ctx, shared) = serve(count).await;
        let done = reseal(&ctx).await.unwrap();
        assert_eq!(done.resealed, count);
        assert_eq!((done.already_current, done.finished), (0, 0));
        assert_all_resealed(&shared, count);
        assert_eq!(shared.lock().unwrap().most_open, RESEAL_PAGE);

        // Run again, there is nothing left to open.
        let again = reseal(&ctx).await.unwrap();
        assert_eq!((again.resealed, again.already_current), (0, count));
        assert_eq!(shared.lock().unwrap().unseal_commits, 3);
    }

    #[tokio::test]
    async fn a_reseal_the_server_would_refuse_opens_nothing() {
        let (ctx, shared) = serve(3).await;
        shared.lock().unwrap().refusal = Some("this preview expired".to_string());
        let err = reseal(&ctx).await.unwrap_err();
        assert!(err.contains("this preview expired"), "{err}");
        assert_eq!(shared.lock().unwrap().unseal_commits, 0);
    }

    #[tokio::test]
    async fn a_wrong_old_key_opens_nothing() {
        let (ctx, shared) = serve(3).await;
        let name = base_key_fingerprint(&NEW, 1);
        let wrong = Keyring::from([(0, [9; 32])]);
        reseal_plan(&ctx, Uuid::nil(), &wrong, &new_key(), Some(&name))
            .await
            .unwrap_err();
        assert_eq!(shared.lock().unwrap().unseal_commits, 0);
    }

    #[tokio::test]
    async fn a_reseal_that_stopped_is_finished_by_running_it_again() {
        let count = 2 * RESEAL_PAGE + 7;
        let (ctx, shared) = serve(count).await;
        // The second page is opened and its seal refused.
        shared.lock().unwrap().fail_seal_in = Some(1);
        let err = reseal(&ctx).await.unwrap_err();
        assert!(err.contains("run the re-seal again"), "{err}");
        assert_eq!(
            shared.lock().unwrap().open(),
            RESEAL_PAGE,
            "one page is open"
        );

        let done = reseal(&ctx).await.unwrap();
        assert_eq!(done.finished, RESEAL_PAGE);
        assert_eq!(done.resealed, 7);
        assert_all_resealed(&shared, count);
        assert_eq!(shared.lock().unwrap().most_open, RESEAL_PAGE);
    }

    /// A claim whose seal would not fit in a request is not opened: the client works
    /// that out from the text before it posts anything about the claim.
    #[tokio::test]
    async fn a_reseal_does_not_open_a_claim_its_seal_would_not_fit() {
        let (ctx, shared) = serve(3).await;
        let large = {
            let mut plan = shared.lock().unwrap();
            let id = *plan.claims.keys().nth(1).unwrap();
            // Fits as text, and not once it is encrypted and encoded.
            plan.max_request_bytes = Some(8 * 1024);
            let key = derive_epoch_key(&OLD, 0);
            let text = "y".repeat(6 * 1024);
            let ct = seal_field(text.as_bytes(), &key, id, 0, FieldTag::Content, 256).unwrap();
            let ct_b64 = b64(&ct);
            plan.claims.insert(id, Held::Sealed { epoch: 0, ct_b64 });
            id
        };
        let err = reseal(&ctx).await.unwrap_err();
        assert!(err.contains(&large.to_string()), "{err}");
        assert!(err.contains("were not opened"), "{err}");
        let plan = shared.lock().unwrap();
        for (id, held) in &plan.claims {
            let Held::Sealed { epoch, .. } = held else {
                panic!("claim {id} was left open");
            };
            assert_eq!(*epoch, i32::from(*id != large), "{id}");
        }
        assert_eq!(plan.unseal_commits, 1);
    }

    /// The server refuses a commit whole for the size of one claim in it. That claim
    /// is named and stays sealed, and the others are re-sealed.
    #[tokio::test]
    async fn a_claim_the_server_finds_too_large_stays_sealed_alone() {
        let count = 9;
        let (ctx, shared) = serve(count).await;
        let large = {
            let mut plan = shared.lock().unwrap();
            let id = *plan.claims.keys().nth(4).unwrap();
            plan.too_large.insert(id);
            id
        };
        let err = reseal(&ctx).await.unwrap_err();
        assert!(err.contains(&large.to_string()), "{err}");
        assert!(err.contains("re-sealed 8 claim(s)"), "{err}");
        assert_eq!(shared.lock().unwrap().open(), 0);
        shared.lock().unwrap().too_large.clear();
        assert_eq!(reseal(&ctx).await.unwrap().resealed, 1);
        assert_all_resealed(&shared, count);
    }

    /// What a stopped run left open is sealed before anything can refuse the run.
    #[tokio::test]
    async fn a_refused_reseal_still_seals_what_an_earlier_run_left_open() {
        let (ctx, shared) = serve(3).await;
        shared.lock().unwrap().fail_seal_in = Some(0);
        reseal(&ctx).await.unwrap_err();
        assert_eq!(shared.lock().unwrap().open(), 3, "CALIBRATION");
        shared.lock().unwrap().refusal = Some("a claim changed hands".to_string());
        let err = reseal(&ctx).await.unwrap_err();
        assert!(err.contains("a claim changed hands"), "{err}");
        assert_eq!(shared.lock().unwrap().open(), 0);
        assert_eq!(shared.lock().unwrap().unseal_commits, 1);
    }

    /// A claim that was opened and not sealed fails the run and is named, on the
    /// run that opened it and on every later one until it is sealed.
    #[tokio::test]
    async fn a_reseal_that_leaves_a_claim_open_fails_and_names_it() {
        let (ctx, shared) = serve(3).await;
        let left = *shared.lock().unwrap().claims.keys().nth(1).unwrap();
        shared.lock().unwrap().withheld.insert(left);
        for run in ["first", "second"] {
            let err = reseal(&ctx).await.expect_err(run);
            assert!(err.contains(&left.to_string()), "{run}: {err}");
            let plan = shared.lock().unwrap();
            for id in plan.claims.keys().filter(|id| **id != left) {
                assert!(!err.contains(&id.to_string()), "{run}: {err}");
            }
        }
        shared.lock().unwrap().withheld.clear();
        reseal(&ctx).await.unwrap();
        assert_all_resealed(&shared, 3);
    }

    /// A claim that changes owner between its unseal and its seal is named by the
    /// run that opened it: no later manifest speaks of it, so that run is the only
    /// one that can. The next run has nothing left to do.
    #[tokio::test]
    async fn a_claim_that_moves_while_it_is_open_is_named_by_that_run() {
        let (ctx, shared) = serve(3).await;
        let left = *shared.lock().unwrap().claims.keys().nth(1).unwrap();
        shared.lock().unwrap().moved.insert(left);
        let err = reseal(&ctx).await.unwrap_err();
        assert!(err.contains(&left.to_string()), "{err}");
        assert!(err.contains("plaintext"), "{err}");
        let again = reseal(&ctx).await.expect("nothing of this group is open");
        assert_eq!((again.resealed, again.already_current), (0, 2));
    }

    /// Without a ciphertext to try a key on, the refusal asks for the fingerprint
    /// from where the key was made. It does not print the one of the key it was
    /// given: pasting that back would confirm nothing.
    #[tokio::test]
    async fn a_first_use_refusal_does_not_print_the_given_keys_fingerprint() {
        let (ctx, shared) = serve(1).await;
        let typed = base_key_fingerprint(&NEW, 1);
        for first_use in [None, Some("0000-not-it"), Some("")] {
            let err = check_sealing_key(&ctx, Uuid::nil(), &new_key(), first_use)
                .await
                .unwrap_err();
            assert!(!err.to_lowercase().contains(&typed.to_lowercase()), "{err}");
            assert!(err.contains("--first-use"), "{err}");
            assert!(err.contains("epigraph-group"), "{err}");
        }
        assert_eq!(shared.lock().unwrap().unseal_commits, 0);
        check_sealing_key(&ctx, Uuid::nil(), &new_key(), Some(&typed))
            .await
            .unwrap();
    }

    /// A rotation between a page's unseal and its seal stops the run before the
    /// retiring key seals anything at the newer epoch.
    #[tokio::test]
    async fn a_rotation_in_the_middle_of_a_reseal_stops_it() {
        let (ctx, shared) = serve(3).await;
        shared.lock().unwrap().rotate_after_unseal = Some(2);
        let err = reseal(&ctx).await.unwrap_err();
        assert!(err.contains("active epoch is 2"), "{err}");
        assert_eq!(
            shared.lock().unwrap().open(),
            3,
            "opened, and not mis-sealed"
        );

        // The next run takes the newer epoch's key.
        let newest = EpochKey {
            epoch: 2,
            base_key: [3; 32],
        };
        let name = base_key_fingerprint(&newest.base_key, 2);
        let keys = Keyring::from([(0, OLD), (1, NEW)]);
        let done = reseal_plan(&ctx, Uuid::nil(), &keys, &newest, Some(&name))
            .await
            .unwrap();
        assert_eq!(done.finished, 3);
        assert_eq!(shared.lock().unwrap().open(), 0);
    }

    /// Every retired epoch a page holds needs its key before the page is opened.
    #[tokio::test]
    async fn a_reseal_without_a_key_for_an_epoch_names_it_and_opens_nothing() {
        let (ctx, shared) = serve(3).await;
        let name = base_key_fingerprint(&NEW, 1);
        let keys = Keyring::from([(7, OLD)]);
        let err = reseal_plan(&ctx, Uuid::nil(), &keys, &new_key(), Some(&name))
            .await
            .unwrap_err();
        assert!(err.contains("epoch(s) 0"), "{err}");
        assert_eq!(shared.lock().unwrap().unseal_commits, 0);
    }
}

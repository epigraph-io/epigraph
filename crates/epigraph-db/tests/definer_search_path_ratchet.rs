//! Every SECURITY DEFINER function pins a `search_path` that lists `pg_temp`
//! last, and the definers that still resolve names through `public` can only
//! become fewer (backlog 368ce622).
//!
//! # The defect class
//!
//! A SECURITY DEFINER body runs with its owner's privileges and resolves every
//! unqualified name through its pinned `search_path`, so that path must not
//! put a schema the session controls ahead of the schemas the body means.
//!
//! * **The session's temporary schema.** A path that does not list `pg_temp`
//!   searches it FIRST for relation and type names (never for functions or
//!   operators); [`a_path_without_pg_temp_searches_the_temporary_schema_first`]
//!   pins that resolution order. The fix is to list `pg_temp` LAST.
//! * **`public`.** A path that lists `public` resolves unqualified built-in
//!   calls through it as well (migration 172's header). The form that does
//!   not depend on `public` is `SET search_path = pg_catalog, pg_temp` with
//!   every relation and function schema-qualified (172's form).
//!
//! # What is pinned
//!
//! * [`every_definer_pins_a_search_path_that_lists_pg_temp_last`]: no definer
//!   outside the system schemas is unpinned, and every pinned path lists
//!   `pg_temp`, last. No allowlist.
//! * [`definers_resolving_through_public_are_exactly_the_register`]: the set of
//!   definers whose path names any schema other than `pg_catalog` / `pg_temp`
//!   equals [`PUBLIC_PATH_REGISTER`] exactly, in both directions, so a NEW
//!   definer that resolves through `public` fails, and a definer moved off
//!   `public` must leave the register in the same change.
//! * [`definers_off_public_name_every_public_object_qualified`]: a definer whose
//!   path is only `pg_catalog, pg_temp` names every `public` relation, type and
//!   function it uses schema-qualified, because on that path an unqualified
//!   relation or type name is not looked up in `public`.
//! * [`no_function_keeps_state_in_a_session_temporary_relation`]: no function
//!   body a definer can run (the definers themselves, and the INVOKER helpers
//!   and triggers they run as their owner) creates a temporary relation or
//!   names a `pg_temp`-qualified one. A temporary relation is the calling
//!   SESSION's, so the caller can create a same-named one first and the body
//!   would use it with the owner's rights. No allowlist.
//! * [`the_refresh_and_revocation_family_resolves_in_pg_catalog_only`][]: the
//!   OAuth refresh-token and access-token revocation definers (the family the
//!   backlog item names first) are on 172's form, keep their owner and grants.
//! * [`migration_190_changes_only_paths_and_the_family_bodies`],
//!   [`migration_190_refuses_to_apply_over_another_body`] and
//!   [`migration_190_sweep_refuses_temp_before_last_and_pins_the_unpinned`]:
//!   what 190 changed, its md5 precondition, and its sweep's refusal and
//!   unpinned / quoted-path branches (shapes a fresh database does not have).
//! * [`the_oauth_family_resolves_in_pg_catalog_only`]: the OAuth
//!   authorization-code, authorize-session and client definers (118 sections
//!   3b and 3c, the next family) are on 172's form since 224, keep their
//!   owner and grants, and run on it;
//!   [`the_oauth_client_approval_ignores_a_public_overload_of_to_jsonb`] is
//!   the resolution 224 closes, observed through the approval's audit row.
//! * [`migration_224_changes_only_the_oauth_family_paths_and_qualifiers`],
//!   [`migration_224_refuses_to_apply_over_another_body`] and
//!   [`the_224_undo_restores_the_oauth_family_on_190s_path`]: what 224
//!   changed, its md5 precondition, and its undo runbook.
//! * [`the_system_agent_family_resolves_in_pg_catalog_only`]: 148's seven
//!   system-agent registry definers (176's body for the `agents` guard) are
//!   on 172's form since 352, keep their owner and grants, and run on it;
//!   [`the_system_agent_audit_ignores_a_public_overload_of_jsonb_build_object`]
//!   is the resolution 352 closes, observed through the registration's audit
//!   row. [`migration_352_changes_only_the_family_paths_and_qualifiers`],
//!   [`migration_352_refuses_to_apply_over_another_body`] and
//!   [`the_352_undo_restores_the_family_on_its_public_path`]: what 352
//!   changed, its md5 precondition, and its undo runbook.
//! * [`the_447_sweep_pins_only_bodies_that_do_not_depend_on_public`]: 447 pins
//!   every remaining definer whose body already qualifies each public name, by
//!   path alone; this is the scan that says which, over whole bodies.
//!   [`migration_447_changes_only_the_listed_paths`],
//!   [`migration_447_refuses_another_body_or_path`] and
//!   [`the_447_undo_restores_each_old_path`]: what 447 changed, its md5 and
//!   path precondition with its precheck runbook, and its undo runbook.
//!   [`the_human_operator_audit_ignores_a_public_overload_from_447`] is the
//!   resolution it closes, below and at 447.
//! * [`the_491_bodies_do_not_depend_on_public`]: the same scan over the last 14
//!   definers, below and at 491, and over the unpinned functions they call.
//!   [`migration_491_changes_only_its_paths_and_four_bodies`],
//!   [`migration_491_refuses_another_body_or_path`],
//!   [`the_491_precheck_lists_five_functions_before_459`] and
//!   [`the_491_undo_restores_the_bodies_and_paths_below_it`]: what 491 changed,
//!   its precondition with its precheck runbook, and its undo runbook.
//!   [`the_role_attach_counts_with_the_built_in_from_491`] is one resolution it
//!   settles, below and at 491.
//! * [`every_sql_definer_off_public_validates_on_its_pinned_path`][]: PostgreSQL
//!   itself resolves every SQL-language body on the path it is pinned to.
//!
//! Each catalog check is CALIBRATED in-test: probe definers of each wrong shape
//! are created on the test database and must be reported.
//!
//! # The rule for later migrations
//!
//! A new SECURITY DEFINER function uses `SET search_path = pg_catalog, pg_temp`
//! and schema-qualifies every relation, type and function it names (built-ins
//! as `pg_catalog.now()`, tables as `public.claims`). A body that still needs
//! `public` on its path lists `pg_temp` LAST (`public, pg_temp` or
//! `pg_catalog, public, pg_temp`) and is added to [`PUBLIC_PATH_REGISTER`]
//! with [`HIGH_WATER`] raised to match, which a reviewer sees. Re-stating a
//! registered function on 172's form removes its entry and lowers
//! [`HIGH_WATER`] by one (the test requires they are equal, so every register
//! change edits the constant).
//!
//! What the unqualified-name scan of pg_catalog-only bodies cannot see: names
//! built inside dynamic SQL strings (`EXECUTE format(...)`) and `regclass` /
//! `regproc` literals (`'claims'::regclass`), which it strips with every other
//! string literal; `DECLARE`d variable types (`v some_type;`) and
//! `CAST(x AS some_type)` (it reads a type only after `::` or before `%`); the
//! second and later relations of a comma-joined `FROM a, b`, and the relation
//! after `DELETE .. USING`; quoted identifiers. No pg_catalog-only body at
//! 190, 224 or 352 uses any of these forms, and 447's stricter scan
//! ([`public_path_dependent_forms`]) covers them for the bodies 447 pins.
//!
//! Uses the non-macro `sqlx::query` forms so the offline `.sqlx/` cache is not
//! extended for one test.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

use sqlx::migrate::Migrator;
use sqlx::PgPool;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");

/// Definers whose pinned path names `public` (every other schema too), by
/// `schema.name(argument types)`. May only shrink: see the module docs.
const PUBLIC_PATH_REGISTER: &[&str] = &[];

/// [`PUBLIC_PATH_REGISTER`]'s length, which must equal it. Raising it is a
/// visible decision to add a definer that resolves through `public`; it falls
/// by one each time a registered definer moves to 172's form.
// 192 -> 190: 236 (live memberships) and 239 (`epigraph_agent_key_set_status`)
// each re-state one registered definer on 172's form; each branch lowered
// it by one on its own, and both are staged here.
// 190 -> 191: 250 registers `epigraph_prune_telemetry_events(integer)` (its
// delete fires 001's INVOKER `cascade_delete_edges`); 192 -> 193 on its own
// branch.
// 191 -> 189: 285 re-creates `epigraph_passkeys_for_ticket` and
// `epigraph_passkeys_for_act` (a new result column) on 172's form.
// 189 -> 188: 311 re-states `epigraph_provision_oauth_agent` on 172's form.
// 188 -> 187: 346's successor on this tree re-states `epigraph_is_group_admin(uuid)` on
// 172's form (staging 2026-11-26: each branch lowered it by one on its own).
// 187 -> 180: 352 re-states 148's seven system-agent registry definers on
// 172's form.
// 180 -> 179: 354 drops `epigraph_inherit_fragment_tenancy_stmt` with the
// harvester tables.
// 179 -> 14: 447 pins the 165 definers whose bodies already qualify every
// public name (path only, no body re-stated). What is left either needs its
// body changed first or is re-stated by other work: 447's header lists each.
// 471 re-states `epigraph_resolve_challenge` on the path 447 gave it: 14 unchanged.
// 14 -> 0: 491 moves the last 14, four of them with a name written out.
const HIGH_WATER: usize = 0;

/// The family 190 re-states on 172's form, plus 172's own rotate definer.
/// `(signature, the application role executes it)`.
const PG_CATALOG_ONLY_FAMILY: &[(&str, bool)] = &[
    (
        "public.epigraph_access_token_revoke(uuid, uuid, timestamp with time zone)",
        true,
    ),
    ("public.epigraph_refresh_token_check(bytea)", true),
    ("public.epigraph_refresh_token_on_reuse(bytea)", false),
    ("public.epigraph_refresh_token_revoke(uuid, text)", true),
    ("public.epigraph_refresh_token_revoke_by_hash(bytea)", true),
    ("public.epigraph_refresh_token_revoke_client(uuid)", true),
    (
        "public.epigraph_refresh_token_rotate(bytea, bytea, timestamp with time zone)",
        true,
    ),
];

/// The functions 190 re-bodies (the family above without 172's rotate).
fn rebodied() -> BTreeSet<&'static str> {
    PG_CATALOG_ONLY_FAMILY
        .iter()
        .map(|(s, _)| *s)
        .filter(|s| !s.contains("refresh_token_rotate"))
        .collect()
}

/// The OAuth authorization-code, authorize-session and client definers (118
/// sections 3b and 3c) 224 re-states on 172's form. `(signature, the
/// application role executes it, the number of `pg_catalog.` qualifiers 224
/// inserts into its 118 body)`. The approve definer is a maintenance act
/// since 188.
const OAUTH_FAMILY_224: &[(&str, bool, usize)] = &[
    ("public.epigraph_oauth_code_consume(bytea)", true, 2),
    (
        "public.epigraph_oauth_session_to_consent(text, text, uuid, text[])",
        true,
        1,
    ),
    ("public.epigraph_oauth_session_take(text)", true, 1),
    ("public.epigraph_oauth_client_lock_for_link(uuid)", true, 0),
    (
        "public.epigraph_oauth_client_link_agent(uuid, uuid)",
        true,
        1,
    ),
    (
        "public.epigraph_oauth_client_approve(uuid, text[], uuid)",
        false,
        3,
    ),
];

/// 148's system-agent registry definers (176's body for the `agents` guard)
/// 352 re-states on 172's form. `(signature, the number of `pg_catalog.`
/// qualifiers 352 inserts into its body)`. Neither PUBLIC nor the
/// application role executes any of them (148's grant set; the owner,
/// `epigraph_maintenance`, holds EXECUTE as owner).
const SYSTEM_AGENT_FAMILY_352: &[(&str, usize)] = &[
    ("public.epigraph_system_agents_guard_insert()", 7),
    ("public.epigraph_system_agents_immutable()", 0),
    ("public.epigraph_system_agents_audit()", 1),
    ("public.epigraph_agents_refuse_registered_system_key()", 1),
    ("public.epigraph_human_operators_refuse_system_agent()", 2),
    (
        "public.epigraph_operator_links_refuse_retired_system_agent()",
        2,
    ),
    ("public.epigraph_register_system_agent(text, uuid, text)", 3),
];

/// The built-ins the family's 148 / 176 bodies call; 352 writes each
/// `pg_catalog.`-qualified.
const SYSTEM_AGENT_FAMILY_BUILTINS: &[&str] = &[
    "current_setting(",
    "pg_advisory_xact_lock(",
    "hashtext(",
    "length(",
    "now(",
    "lower(",
    "encode(",
    "jsonb_build_object(",
    "format(",
];

/// One `definers` row: signature, `search_path`, `proconfig`, owner, ACL,
/// volatility, body.
type DefinerRow = (
    String,
    Option<String>,
    Option<Vec<String>>,
    String,
    Option<String>,
    String,
    String,
    String,
);

#[derive(Debug, Clone, PartialEq, Eq)]
struct Definer {
    /// `search_path` as the catalog stores it, `None` when unpinned.
    path: Option<String>,
    /// Every `proconfig` entry, in order.
    config: Vec<String>,
    owner: String,
    acl: Option<String>,
    volatile: String,
    /// Language, strictness, parallel safety, cost, rows and leakproofness: a
    /// `CREATE OR REPLACE` resets each one it does not name.
    attributes: String,
    src: String,
}

impl Definer {
    fn path_items(&self) -> Option<Vec<String>> {
        self.path.as_ref().map(|p| {
            p.split(',')
                .map(|s| s.trim().trim_matches('"').to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
    }

    fn resolves_through_another_schema(&self) -> bool {
        self.path_items()
            .is_some_and(|items| items.iter().any(|s| s != "pg_catalog" && s != "pg_temp"))
    }
}

/// Every SECURITY DEFINER function outside the system schemas and outside any
/// extension, by `schema.name(argument types)`.
async fn definers(pool: &PgPool) -> BTreeMap<String, Definer> {
    let rows: Vec<DefinerRow> = sqlx::query_as(
        "SELECT format('%s.%s(%s)', n.nspname, p.proname, \
                           pg_catalog.oidvectortypes(p.proargtypes)), \
                    (SELECT pg_catalog.substr(c, 13) FROM pg_catalog.unnest(p.proconfig) c \
                      WHERE c LIKE 'search_path=%' LIMIT 1), \
                    p.proconfig, \
                    pg_catalog.pg_get_userbyid(p.proowner)::text, \
                    p.proacl::text, p.provolatile::text, \
                    format('language %s strict %s parallel %s cost %s rows %s leakproof %s', \
                           (SELECT l.lanname FROM pg_catalog.pg_language l \
                             WHERE l.oid = p.prolang), \
                           p.proisstrict, p.proparallel, p.procost, p.prorows, \
                           p.proleakproof), \
                    p.prosrc \
               FROM pg_catalog.pg_proc p \
               JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace \
              WHERE p.prosecdef \
                AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
                AND n.nspname !~ '^pg_(toast|temp)' \
                AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d \
                                 WHERE d.classid = 'pg_catalog.pg_proc'::regclass \
                                   AND d.objid = p.oid AND d.deptype = 'e')",
    )
    .fetch_all(pool)
    .await
    .expect("read the definers");
    rows.into_iter()
        .map(
            |(sig, path, config, owner, acl, volatile, attributes, src)| {
                (
                    sig,
                    Definer {
                        path,
                        config: config.unwrap_or_default(),
                        owner,
                        acl,
                        volatile,
                        attributes,
                        src,
                    },
                )
            },
        )
        .collect()
}

/// The definers whose path is unpinned, omits `pg_temp`, or lists it anywhere
/// but last, with the reason.
fn temp_shadowable(defs: &BTreeMap<String, Definer>) -> BTreeMap<String, String> {
    defs.iter()
        .filter_map(|(sig, d)| {
            let why = match d.path_items() {
                None => Some("no search_path pinned".to_string()),
                Some(items) if items.last().map(String::as_str) != Some("pg_temp") => {
                    Some(format!("pg_temp is not listed last: {:?}", d.path))
                }
                Some(items) if items.iter().filter(|s| *s == "pg_temp").count() != 1 => {
                    Some(format!("pg_temp listed twice: {:?}", d.path))
                }
                Some(_) => None,
            };
            why.map(|w| (sig.clone(), w))
        })
        .collect()
}

fn through_public(defs: &BTreeMap<String, Definer>) -> BTreeSet<String> {
    defs.iter()
        .filter(|(_, d)| d.resolves_through_another_schema())
        .map(|(s, _)| s.clone())
        .collect()
}

/// `src` with comments and string literals blanked (so a name inside a
/// message or a dynamic-SQL string is not read as a reference), lowercased.
fn code_only(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\'' {
            i += 1;
            while i < b.len() {
                if b[i] == b'\'' {
                    if b.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str("''");
        } else if b[i] == b'-' && b.get(i + 1) == Some(&b'-') {
            i = src[i..].find('\n').map_or(b.len(), |n| i + n);
        } else if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            i = src[i + 2..].find("*/").map_or(b.len(), |n| i + 2 + n + 2);
            out.push(' ');
        } else {
            // Push the whole (possibly multi-byte) character.
            let ch = src[i..].chars().next().expect("a char");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out.to_lowercase()
}

/// One identifier of a code-only body: the word, the non-space character
/// before it, the non-space character after it, and the word before it.
struct Word<'a> {
    word: &'a str,
    before: Option<char>,
    two_before: Option<char>,
    after: Option<char>,
    prev_word: Option<&'a str>,
}

fn words(code: &str) -> Vec<Word<'_>> {
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '$';
    let chars: Vec<(usize, char)> = code.char_indices().collect();
    let mut out: Vec<Word<'_>> = Vec::new();
    let mut k = 0;
    let mut prev_word: Option<&str> = None;
    while k < chars.len() {
        let (start, c) = chars[k];
        if !(c.is_ascii_alphabetic() || c == '_') {
            k += 1;
            continue;
        }
        let mut e = k;
        while e < chars.len() && is_ident(chars[e].1) {
            e += 1;
        }
        let end = chars.get(e).map_or(code.len(), |(i, _)| *i);
        let word = &code[start..end];
        let mut bk = k;
        let mut before = None;
        let mut two_before = None;
        while bk > 0 {
            bk -= 1;
            if !chars[bk].1.is_whitespace() {
                before = Some(chars[bk].1);
                two_before = bk.checked_sub(1).map(|j| chars[j].1);
                break;
            }
        }
        let after = chars[e..]
            .iter()
            .map(|(_, c)| *c)
            .find(|c| !c.is_whitespace());
        out.push(Word {
            word,
            before,
            two_before,
            after,
            prev_word,
        });
        prev_word = Some(word);
        k = e;
    }
    out
}

/// The `public` names a pg_catalog-only body must qualify:
/// `(relations, types, functions)`. Functions that share a name with a
/// pg_catalog function (pgvector's `avg` / `sum`) are left out: unqualified,
/// they resolve to pg_catalog on such a path, which is the intent.
async fn public_names(pool: &PgPool) -> (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>) {
    let rels: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_catalog.pg_class c \
          WHERE c.relnamespace = 'public'::regnamespace \
            AND c.relkind IN ('r', 'v', 'm', 'p', 'f', 'S')",
    )
    .fetch_all(pool)
    .await
    .expect("public relations");
    let types: Vec<String> = sqlx::query_scalar(
        "SELECT t.typname::text FROM pg_catalog.pg_type t \
          WHERE t.typnamespace = 'public'::regnamespace AND t.typtype IN ('e', 'd', 'c')",
    )
    .fetch_all(pool)
    .await
    .expect("public types");
    let fns: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT p.proname::text FROM pg_catalog.pg_proc p \
          WHERE p.pronamespace = 'public'::regnamespace \
            AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc q \
                             WHERE q.pronamespace = 'pg_catalog'::regnamespace \
                               AND q.proname = p.proname)",
    )
    .fetch_all(pool)
    .await
    .expect("public functions");
    (
        rels.into_iter().collect(),
        types.into_iter().collect(),
        fns.into_iter().collect(),
    )
}

/// The unqualified `public` references in one body, as `kind name`.
fn unqualified_public_refs(
    src: &str,
    rels: &BTreeSet<String>,
    types: &BTreeSet<String>,
    fns: &BTreeSet<String>,
) -> BTreeSet<String> {
    const RELATION_KEYWORDS: &[&str] = &["from", "join", "update", "into", "table", "only"];
    let code = code_only(src);
    let mut out = BTreeSet::new();
    for w in words(&code) {
        if w.before == Some('.') || w.before == Some('"') {
            continue;
        }
        if rels.contains(w.word) && w.prev_word.is_some_and(|p| RELATION_KEYWORDS.contains(&p)) {
            out.insert(format!("relation {}", w.word));
        }
        if types.contains(w.word)
            && ((w.before == Some(':') && w.two_before == Some(':')) || w.after == Some('%'))
        {
            out.insert(format!("type {}", w.word));
        }
        if fns.contains(w.word) && w.after == Some('(') {
            out.insert(format!("function {}", w.word));
        }
    }
    out
}

/// Probe definers, one per wrong shape the checks must report. plpgsql bodies
/// are not resolved at CREATE, so a probe naming `claims` unqualified on a
/// pg_catalog-only path can be created.
const PROBES: &str = r#"
CREATE FUNCTION public.b04_probe_unpinned() RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN RETURN 1; END $$;
CREATE FUNCTION public.b04_probe_temp_first() RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
    AS $$ BEGIN RETURN 1; END $$;
CREATE FUNCTION public.b04_probe_temp_not_last() RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_temp, public
    AS $$ BEGIN RETURN 1; END $$;
CREATE FUNCTION public.b04_probe_temp_twice() RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_temp, public, pg_temp
    AS $$ BEGIN RETURN 1; END $$;
CREATE FUNCTION public.b04_probe_public_last_temp() RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp
    AS $$ BEGIN RETURN 1; END $$;
CREATE FUNCTION public.b04_probe_unqualified(p uuid) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v bigint;
BEGIN
    -- comment naming FROM claims is not a reference
    RAISE NOTICE 'neither is a message naming FROM claims';
    SELECT count(*) INTO v FROM claims c WHERE c.id = p;
    PERFORM epigraph_bypass();
    RETURN v;
END $$;
CREATE FUNCTION public.b04_probe_qualified(p uuid) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v bigint;
BEGIN
    SELECT pg_catalog.count(*) INTO v FROM public.claims c WHERE c.id = p;
    PERFORM public.epigraph_bypass();
    RETURN v;
END $$;
"#;

#[sqlx::test(migrations = "../../migrations")]
async fn every_definer_pins_a_search_path_that_lists_pg_temp_last(pool: PgPool) {
    let at_head = definers(&pool).await;
    assert!(
        at_head.len() > 100,
        "CALIBRATION: the scan sees the schema's definers ({})",
        at_head.len()
    );
    let bad = temp_shadowable(&at_head);

    sqlx::raw_sql(PROBES).execute(&pool).await.expect("probes");
    let with_probes = temp_shadowable(&definers(&pool).await);
    let probed: BTreeSet<&str> = with_probes
        .keys()
        .filter(|k| !bad.contains_key(*k))
        .map(String::as_str)
        .collect();
    assert_eq!(
        probed,
        BTreeSet::from([
            "public.b04_probe_temp_first()",
            "public.b04_probe_temp_not_last()",
            "public.b04_probe_temp_twice()",
            "public.b04_probe_unpinned()",
        ]),
        "CALIBRATION: exactly the unpinned, temp-unlisted, temp-first and temp-twice \
         probes are reported"
    );
    assert!(
        with_probes["public.b04_probe_temp_twice()"].contains("listed twice"),
        "CALIBRATION: a path listing pg_temp first and last is reported as such: {:?}",
        with_probes["public.b04_probe_temp_twice()"]
    );

    assert!(
        bad.is_empty(),
        "{} SECURITY DEFINER function(s) do not pin a search_path that lists pg_temp \
         exactly once, LAST (unpinned, unlisted, or listed earlier). Pin \
         `SET search_path = pg_catalog, pg_temp` (172's form) or append `, pg_temp`:\n{}",
        bad.len(),
        bad.iter()
            .map(|(s, w)| format!("  {s}: {w}"))
            .collect::<Vec<_>>()
            .join("\n")
    );

    // A path change by ALTER FUNCTION keeps every other config entry: the
    // un-retract definer's transaction-local marker (184) survives.
    let unretract = at_head
        .get("public.epigraph_unretract_mass_function(uuid, text, uuid, uuid)")
        .expect("184's un-retract definer");
    assert!(
        unretract
            .config
            .iter()
            .any(|c| c.starts_with("epigraph.mf_unretract_id=")),
        "the un-retract definer keeps its epigraph.mf_unretract_id entry: {:?}",
        unretract.config
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn definers_resolving_through_public_are_exactly_the_register(pool: PgPool) {
    let measured = through_public(&definers(&pool).await);

    sqlx::raw_sql(PROBES).execute(&pool).await.expect("probes");
    let with_probes = through_public(&definers(&pool).await);
    let probed: BTreeSet<&str> = with_probes
        .difference(&measured)
        .map(String::as_str)
        .collect();
    assert_eq!(
        probed,
        BTreeSet::from([
            "public.b04_probe_public_last_temp()",
            "public.b04_probe_temp_first()",
            "public.b04_probe_temp_not_last()",
            "public.b04_probe_temp_twice()",
        ]),
        "CALIBRATION: exactly the probes whose path names public are seen"
    );

    let register: BTreeSet<String> = PUBLIC_PATH_REGISTER.iter().map(|s| s.to_string()).collect();
    assert_eq!(
        register.len(),
        PUBLIC_PATH_REGISTER.len(),
        "PUBLIC_PATH_REGISTER lists an entry twice"
    );
    assert_eq!(
        PUBLIC_PATH_REGISTER.len(),
        HIGH_WATER,
        "PUBLIC_PATH_REGISTER's length is not HIGH_WATER: raise HIGH_WATER with a new entry \
         (a visible decision), lower it with a removed one"
    );
    let unlisted: Vec<&String> = measured.difference(&register).collect();
    let stale: Vec<&String> = register.difference(&measured).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "the definers whose search_path names public are not PUBLIC_PATH_REGISTER.\n\
         UNLISTED (a new definer resolving through public: pin `SET search_path = \
         pg_catalog, pg_temp` and schema-qualify every name, 172's form):\n{}\n\
         STALE (no longer a definer on a public path: remove the entry):\n{}\n\
         measured ({}):\n{}",
        unlisted
            .iter()
            .map(|s| format!("  {s}"))
            .collect::<Vec<_>>()
            .join("\n"),
        stale
            .iter()
            .map(|s| format!("  {s}"))
            .collect::<Vec<_>>()
            .join("\n"),
        measured.len(),
        measured
            .iter()
            .map(|s| format!("    \"{s}\","))
            .collect::<Vec<_>>()
            .join("\n"),
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn definers_off_public_name_every_public_object_qualified(pool: PgPool) {
    sqlx::raw_sql(PROBES).execute(&pool).await.expect("probes");
    let (rels, types, fns) = public_names(&pool).await;
    assert!(
        rels.contains("claims") && fns.contains("epigraph_bypass") && !fns.contains("sum"),
        "CALIBRATION: the public name sets are read"
    );
    let defs = definers(&pool).await;
    let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut scanned = 0;
    for (sig, d) in &defs {
        if d.path.is_none() || d.resolves_through_another_schema() {
            continue;
        }
        scanned += 1;
        let refs = unqualified_public_refs(&d.src, &rels, &types, &fns);
        if !refs.is_empty() {
            found.insert(sig.clone(), refs);
        }
    }
    assert_eq!(
        found.remove("public.b04_probe_unqualified(uuid)"),
        Some(BTreeSet::from([
            "function epigraph_bypass".to_string(),
            "relation claims".to_string(),
        ])),
        "CALIBRATION: the unqualified probe's two references are reported, and the \
         comment and the message naming claims are not"
    );
    assert!(
        !found.contains_key("public.b04_probe_qualified(uuid)"),
        "CALIBRATION: the qualified probe is clean"
    );
    assert!(
        scanned >= 3,
        "CALIBRATION: pg_catalog-only definers were scanned ({scanned})"
    );
    assert!(
        found.is_empty(),
        "pg_catalog-only definers name public objects unqualified (on a \
         `pg_catalog, pg_temp` path such a name is not looked up in public; a function \
         fails 42883). Qualify them `public.<name>`:\n{found:#?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_refresh_and_revocation_family_resolves_in_pg_catalog_only(pool: PgPool) {
    let defs = definers(&pool).await;
    for (sig, app_executes) in PG_CATALOG_ONLY_FAMILY {
        let d = defs
            .get(*sig)
            .unwrap_or_else(|| panic!("{sig} is not a SECURITY DEFINER function"));
        assert_eq!(
            d.config,
            vec!["search_path=pg_catalog, pg_temp".to_string()],
            "{sig}: 172's path"
        );
        assert_eq!(d.owner, "epigraph_maintenance", "{sig}: owner");
        // Style pin, not the security property: on this path an unqualified
        // built-in still resolves in pg_catalog. It keeps the bodies on 172's
        // written form, so a re-statement copied from 118 / 141 shows up here.
        let code = code_only(&d.src);
        for builtin in ["now(", "jsonb_build_object(", "unnest("] {
            let all = code.matches(builtin).count();
            let qualified = code.matches(&format!("pg_catalog.{builtin}")).count();
            assert_eq!(
                all, qualified,
                "{sig}: an unqualified {builtin}..) remains; 172's written form qualifies \
                 every built-in (a body copied from 118 / 141?)"
            );
        }
        let can: (bool, bool) = sqlx::query_as(
            "SELECT has_function_privilege('public', $1::regprocedure, 'EXECUTE'), \
                    has_function_privilege('epigraph_app', $1::regprocedure, 'EXECUTE')",
        )
        .bind(*sig)
        .fetch_one(&pool)
        .await
        .expect("privileges");
        assert_eq!(
            can,
            (false, *app_executes),
            "{sig}: (PUBLIC, epigraph_app) EXECUTE"
        );
    }
    // A pg_catalog-first body still reaches the tables it names.
    let n: i64 = sqlx::query_scalar("SELECT public.epigraph_refresh_token_revoke_client($1)")
        .bind(uuid::Uuid::new_v4())
        .fetch_one(&pool)
        .await
        .expect("revoke_client runs on its pinned path");
    assert_eq!(n, 0);
}

fn below(version: i64) -> Migrator {
    Migrator {
        migrations: Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version < version)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

async fn migrate(pool: &PgPool, migrator: &Migrator) -> Result<(), String> {
    let mut conn = pool.acquire().await.expect("acquire");
    let r = migrator.run(&mut *conn).await.map_err(|e| e.to_string());
    release_migration_lock(&mut conn).await;
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    r
}

/// 190 changes, on every definer that existed before it, only the
/// `search_path` entry (pg_temp appended where it was missing), except the
/// family it re-states, whose path becomes `pg_catalog, pg_temp` and whose
/// body changes only by qualification. No definer appears or disappears, and
/// no owner, ACL or volatility moves.
#[sqlx::test(migrations = false)]
async fn migration_190_changes_only_paths_and_the_family_bodies(pool: PgPool) {
    migrate(&pool, &below(190)).await.expect("migrate to 189");
    let before = definers(&pool).await;
    migrate(&pool, &below(191)).await.expect("migrate to 190");
    let after = definers(&pool).await;
    assert_eq!(
        before.keys().collect::<Vec<_>>(),
        after.keys().collect::<Vec<_>>(),
        "190 adds or drops no definer"
    );
    let family = rebodied();
    let mut appended = 0;
    for (sig, b) in &before {
        let a = &after[sig];
        assert_eq!(
            (&a.owner, &a.acl, &a.volatile),
            (&b.owner, &b.acl, &b.volatile),
            "{sig}: owner, ACL and volatility unchanged"
        );
        let other = |d: &Definer| -> Vec<String> {
            d.config
                .iter()
                .filter(|c| !c.starts_with("search_path="))
                .cloned()
                .collect()
        };
        assert_eq!(other(a), other(b), "{sig}: other config entries unchanged");
        if family.contains(sig.as_str()) {
            assert_eq!(a.path.as_deref(), Some("pg_catalog, pg_temp"), "{sig}");
            assert_ne!(a.src, b.src, "{sig}: 190 re-states the body");
            // The body changes by qualification only: strip the qualifiers
            // 190 adds and the two bodies are the same text.
            let unqualify = |s: &str| s.replace("pg_catalog.", "");
            assert_eq!(
                unqualify(&a.src),
                unqualify(&b.src),
                "{sig}: qualification only"
            );
            continue;
        }
        assert_eq!(a.src, b.src, "{sig}: body unchanged");
        let bp = b.path.clone().expect("every definer before 190 is pinned");
        if b.path_items().unwrap().last().map(String::as_str) == Some("pg_temp") {
            assert_eq!(
                a.path, b.path,
                "{sig}: an already temp-last path is untouched"
            );
        } else {
            assert_eq!(
                a.path,
                Some(format!("{bp}, pg_temp")),
                "{sig}: pg_temp appended"
            );
            appended += 1;
        }
    }
    assert!(appended > 0, "CALIBRATION: 190 appended pg_temp somewhere");
    assert!(
        family.iter().all(|s| before.contains_key(*s)),
        "CALIBRATION: the re-stated family exists before 190"
    );
}

/// 190 re-states each family body whole, so it refuses to apply over any
/// other body and changes nothing (its path sweep included).
/// POSITIVE CONTROL: restored to the exact body, 190 applies.
#[sqlx::test(migrations = false)]
async fn migration_190_refuses_to_apply_over_another_body(pool: PgPool) {
    migrate(&pool, &below(190)).await.expect("migrate to 189");
    let sig = "public.epigraph_refresh_token_revoke(uuid, text)";
    let original: String =
        sqlx::query_scalar("SELECT prosrc FROM pg_catalog.pg_proc WHERE oid = $1::regprocedure")
            .bind(sig)
            .fetch_one(&pool)
            .await
            .expect("the body before 190");
    let set_body = |src: String| {
        let pool = pool.clone();
        async move {
            sqlx::raw_sql(&format!(
                "CREATE OR REPLACE FUNCTION public.epigraph_refresh_token_revoke(p_id uuid, p_reason text) \
                 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER \
                 SET search_path = pg_catalog, public AS $body${src}$body$"
            ))
            .execute(&pool)
            .await
            .expect("re-body");
        }
    };
    set_body(format!("{original}-- a later migration's delta\n")).await;
    let before = definers(&pool).await;
    let err = migrate(&pool, &below(191))
        .await
        .expect_err("190 over another body");
    assert!(
        err.contains("is not the body 190 re-states"),
        "the refusal names the reason: {err}"
    );
    let applied: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = 190)")
            .fetch_one(&pool)
            .await
            .expect("probe");
    assert!(!applied, "a refused 190 is not recorded");
    assert_eq!(
        definers(&pool).await,
        before,
        "a refused 190 changes no definer"
    );

    set_body(original).await;
    migrate(&pool, &below(191))
        .await
        .expect("POSITIVE CONTROL: over the pre-190 body, 190 applies");
}

/// 190's sweep on path shapes a fresh database does not have, so the ratchets
/// above cannot see them: a path that lists `pg_temp` before another schema
/// (alone, or also last) is refused and changes nothing; once it is gone, an
/// unpinned definer gets `pg_catalog, <its schema>, pg_temp`, a quoted path
/// item survives the append, an already temp-last path is untouched, and
/// other config entries are kept.
#[sqlx::test(migrations = false)]
async fn migration_190_sweep_refuses_temp_before_last_and_pins_the_unpinned(pool: PgPool) {
    migrate(&pool, &below(190)).await.expect("migrate to 189");
    sqlx::raw_sql(
        r#"
CREATE FUNCTION public.b04_sweep_unpinned() RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN RETURN 1; END $$;
CREATE FUNCTION public.b04_sweep_quoted() RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = "$user", public
    AS $$ BEGIN RETURN 1; END $$;
CREATE FUNCTION public.b04_sweep_already_last() RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp
    AS $$ BEGIN RETURN 1; END $$;
"#,
    )
    .execute(&pool)
    .await
    .expect("sweep probes");

    for (bad, path) in [
        ("b04_sweep_temp_first", "pg_temp, public"),
        ("b04_sweep_temp_twice", "pg_temp, public, pg_temp"),
    ] {
        sqlx::raw_sql(&format!(
            "CREATE FUNCTION public.{bad}() RETURNS integer LANGUAGE plpgsql SECURITY DEFINER \
             SET search_path = {path} AS $$ BEGIN RETURN 1; END $$"
        ))
        .execute(&pool)
        .await
        .expect("refusal probe");
        let before = definers(&pool).await;
        let err = migrate(&pool, &below(191))
            .await
            .expect_err("190 over a path listing pg_temp before another schema");
        assert!(
            err.contains("lists pg_temp before another schema") && err.contains(bad),
            "{path}: the refusal names the reason and the function: {err}"
        );
        let applied: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = 190)",
        )
        .fetch_one(&pool)
        .await
        .expect("probe");
        assert!(!applied, "{path}: a refused 190 is not recorded");
        assert_eq!(
            definers(&pool).await,
            before,
            "{path}: a refused 190 changes no definer (its re-bodies roll back too)"
        );
        sqlx::raw_sql(&format!("DROP FUNCTION public.{bad}()"))
            .execute(&pool)
            .await
            .expect("drop the refusal probe");
    }

    migrate(&pool, &below(191))
        .await
        .expect("POSITIVE CONTROL: without the refused shapes, 190 applies");
    let after = definers(&pool).await;
    for (sig, want) in [
        (
            "public.b04_sweep_unpinned()",
            "search_path=pg_catalog, public, pg_temp",
        ),
        (
            "public.b04_sweep_quoted()",
            r#"search_path="$user", public, pg_temp"#,
        ),
        (
            "public.b04_sweep_already_last()",
            "search_path=public, pg_temp",
        ),
    ] {
        assert_eq!(after[sig].config, vec![want.to_string()], "{sig}");
    }
    assert!(
        after["public.epigraph_unretract_mass_function(uuid, text, uuid, uuid)"]
            .config
            .iter()
            .any(|c| c.starts_with("epigraph.mf_unretract_id=")),
        "the sweep keeps the un-retract definer's other config entry"
    );
}

/// `current_schemas(true)` under `path`, with the session's temporary schema
/// written `pg_temp`.
async fn schema_order(conn: &mut sqlx::PgConnection, path: &str) -> Vec<String> {
    sqlx::query(&format!("SET LOCAL search_path = {path}"))
        .execute(&mut *conn)
        .await
        .expect("set the path");
    let s: Vec<String> = sqlx::query_scalar("SELECT pg_catalog.current_schemas(true)::text[]")
        .fetch_one(&mut *conn)
        .await
        .expect("current_schemas");
    s.into_iter()
        .map(|n| {
            if n.starts_with("pg_temp_") {
                "pg_temp".to_string()
            } else {
                n
            }
        })
        .collect()
}

/// The PostgreSQL resolution order every check above relies on: a path that
/// does not list `pg_temp` searches the session's temporary schema first;
/// listing it puts it where it is listed.
#[sqlx::test(migrations = false)]
async fn a_path_without_pg_temp_searches_the_temporary_schema_first(pool: PgPool) {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("CREATE TEMP TABLE b04_premise (x integer) ON COMMIT DROP")
        .execute(&mut *tx)
        .await
        .expect("a temporary schema exists for the session");
    assert_eq!(
        schema_order(&mut tx, "pg_catalog, public").await,
        ["pg_temp", "pg_catalog", "public"],
        "pg_temp unlisted: searched first"
    );
    assert_eq!(
        schema_order(&mut tx, "pg_catalog, pg_temp").await,
        ["pg_catalog", "pg_temp"],
        "pg_temp listed last: searched last"
    );
    assert_eq!(
        schema_order(&mut tx, "public, pg_temp").await,
        ["pg_catalog", "public", "pg_temp"],
        "pg_catalog unlisted: searched first; pg_temp listed last: searched last"
    );
}

/// What a definer body does with the session's temporary schema, by form:
/// creating a temporary relation, or naming a `pg_temp`-qualified one. Read on
/// the RAW body, lowercased with whitespace collapsed, so a dynamic-SQL string
/// (`EXECUTE 'CREATE TEMP TABLE ..'`) is seen too. A `search_path` value such
/// as `'public, pg_temp'` names no relation (no dot) and is not reported.
fn session_temp_uses(src: &str) -> BTreeSet<&'static str> {
    let flat = src
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace(" .", ".")
        .replace(". ", ".");
    const FORMS: &[(&str, &str)] = &[
        ("create temp ", "CREATE TEMP"),
        ("create temporary ", "CREATE TEMP"),
        ("create global temp", "CREATE TEMP"),
        ("create local temp", "CREATE TEMP"),
        ("create unlogged temp", "CREATE TEMP"),
        ("into temp ", "SELECT INTO TEMP"),
        ("into temporary ", "SELECT INTO TEMP"),
        ("pg_temp.", "pg_temp-qualified relation"),
        ("\"pg_temp\".", "pg_temp-qualified relation"),
    ];
    FORMS
        .iter()
        .filter(|(needle, _)| flat.contains(needle))
        .map(|(_, form)| *form)
        .collect()
}

/// Every function body a definer can run, by `schema.name(argument types)`:
/// every function and procedure outside the system schemas and outside any
/// extension, SECURITY DEFINER or not, except those whose body is a C symbol
/// (`c`, `internal`), with `prosecdef`.
///
/// Not only the definers: an INVOKER function a definer calls, and an INVOKER
/// trigger a definer's statement fires, run with `current_user` = the
/// definer's owner, so a temporary relation one of them creates or names is
/// the caller's to plant exactly as if the definer named it. 206's write
/// window fires 001's invoker `trigger_validate_edge_refs` ->
/// `validate_edge_reference`, for one. The set is wider than what a definer
/// can reach (an invoker function the caller runs directly gains nothing), and
/// deliberately so: walking calls, dynamic SQL and the triggers each statement
/// fires is a fragile analysis, and the superset costs nothing at head.
async fn function_bodies(pool: &PgPool) -> BTreeMap<String, (bool, String)> {
    let rows: Vec<(String, bool, String)> = sqlx::query_as(
        "SELECT format('%s.%s(%s)', n.nspname, p.proname, \
                           pg_catalog.oidvectortypes(p.proargtypes)), \
                    p.prosecdef, p.prosrc \
               FROM pg_catalog.pg_proc p \
               JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace \
               JOIN pg_catalog.pg_language l ON l.oid = p.prolang \
              WHERE l.lanname NOT IN ('c', 'internal') \
                AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
                AND n.nspname !~ '^pg_(toast|temp)' \
                AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d \
                                 WHERE d.classid = 'pg_catalog.pg_proc'::regclass \
                                   AND d.objid = p.oid AND d.deptype = 'e')",
    )
    .fetch_all(pool)
    .await
    .expect("read the function bodies");
    rows.into_iter()
        .map(|(sig, secdef, src)| (sig, (secdef, src)))
        .collect()
}

/// Probe functions for [`no_function_keeps_state_in_a_session_temporary_relation`]:
/// each form it must report, and one it must not.
const TEMP_PROBES: &str = r#"
CREATE FUNCTION public.tmp_probe_static() RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    CREATE TEMP TABLE IF NOT EXISTS pg_temp.tmp_probe (x integer) ON COMMIT DROP;
    RETURN 1;
END $$;
CREATE FUNCTION public.tmp_probe_dynamic() RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    EXECUTE 'CREATE   TEMPORARY TABLE tmp_probe (x integer)';
    RETURN 1;
END $$;
CREATE FUNCTION public.tmp_probe_reads() RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM 1 FROM pg_temp . tmp_probe;
    RETURN 1;
END $$;
CREATE FUNCTION public.tmp_probe_path_only() RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM pg_catalog.set_config('search_path', 'public, pg_temp', true);
    RETURN 1;
END $$;
CREATE FUNCTION public.tmp_probe_invoker_trigger() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    CREATE TEMP TABLE IF NOT EXISTS tmp_probe_seen (x integer);
    RETURN NEW;
END $$;
"#;

/// No function a SECURITY DEFINER body can run keeps state in a
/// session-temporary relation: not the definers, and not the INVOKER helpers
/// and triggers they run as their owner ([`function_bodies`]).
///
/// A temporary relation belongs to the SESSION, not to the definer's owner, so
/// the caller can create one of the same name before the call (with its own
/// triggers and rows), and `CREATE TEMP TABLE IF NOT EXISTS` then adopts it.
/// The body would read and write the caller's relation with the owner's
/// privileges. Classify into local variables, arrays or a CTE instead. 115's
/// `epigraph_delete_mass_functions_scoped` and 206's visibility acts do. The
/// behavioural pin for 206 is the app-role test
/// `a_temp_table_planted_by_the_caller_cannot_steer_publicize_or_share`
/// (epigraph-mcp). No allowlist.
#[sqlx::test(migrations = "../../migrations")]
async fn no_function_keeps_state_in_a_session_temporary_relation(pool: PgPool) {
    let scan =
        |fns: &BTreeMap<String, (bool, String)>| -> BTreeMap<String, BTreeSet<&'static str>> {
            fns.iter()
                .map(|(sig, (_, src))| (sig.clone(), session_temp_uses(src)))
                .filter(|(_, forms)| !forms.is_empty())
                .collect()
        };
    let at_head_fns = function_bodies(&pool).await;
    let definer_count = at_head_fns.values().filter(|(secdef, _)| *secdef).count();
    assert!(
        definer_count > 100 && at_head_fns.len() > definer_count,
        "CALIBRATION: the scan sees the schema's definers ({definer_count}) and more \
         ({} functions)",
        at_head_fns.len()
    );
    for invoker in [
        "public.trigger_validate_edge_refs()",
        "public.validate_edge_reference(uuid, character varying)",
    ] {
        assert!(
            at_head_fns.get(invoker).is_some_and(|(secdef, _)| !secdef),
            "CALIBRATION: the scan sees {invoker}, an INVOKER function 206's write window runs"
        );
    }
    let at_head = scan(&at_head_fns);

    sqlx::raw_sql(TEMP_PROBES)
        .execute(&pool)
        .await
        .expect("probes");
    let with_probes = scan(&function_bodies(&pool).await);
    let probed: BTreeMap<&str, &BTreeSet<&str>> = with_probes
        .iter()
        .filter(|(k, _)| !at_head.contains_key(*k))
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    assert_eq!(
        probed,
        BTreeMap::from([
            (
                "public.tmp_probe_dynamic()",
                &BTreeSet::from(["CREATE TEMP"])
            ),
            (
                "public.tmp_probe_invoker_trigger()",
                &BTreeSet::from(["CREATE TEMP"])
            ),
            (
                "public.tmp_probe_reads()",
                &BTreeSet::from(["pg_temp-qualified relation"])
            ),
            (
                "public.tmp_probe_static()",
                &BTreeSet::from(["CREATE TEMP", "pg_temp-qualified relation"])
            ),
        ]),
        "CALIBRATION: the static, dynamic-SQL, qualified-read and INVOKER-trigger probes are \
         reported, and a body that only sets a search_path naming pg_temp is not"
    );

    assert!(
        at_head.is_empty(),
        "{} function(s) a SECURITY DEFINER body can run create or name a session-temporary \
         relation, which the caller's session can create first. Keep the state in local \
         variables, arrays or a CTE:\n{}",
        at_head.len(),
        at_head
            .iter()
            .map(|(s, f)| format!("  {s}: {f:?}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

fn repo_text(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn sqlstate<T>(r: &Result<T, sqlx::Error>) -> Option<String> {
    r.as_ref()
        .err()
        .and_then(|e| e.as_database_error())
        .and_then(|d| d.code())
        .map(|c| c.into_owned())
}

/// A client row the OAuth definers act on, inserted on the test's superuser
/// pool.
async fn seed_oauth_client(pool: &PgPool, status: &str) -> uuid::Uuid {
    epigraph_db::repos::oauth_client::OAuthClientRepository::create(
        pool,
        &format!("b15_{}", uuid::Uuid::new_v4().simple()),
        None,
        "b15 client",
        "human",
        &["claims:read".to_string()],
        &["claims:read".to_string()],
        status,
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .expect("seed an OAuth client")
}

/// Migration 224: the OAuth authorization-code, authorize-session and client
/// definers are on 172's form, keep their owner and grants (188's revoke on
/// the approve definer included), and run on that path over real rows.
///
/// Fails before 224: each pins `pg_catalog, public, pg_temp` (190's sweep of
/// 118's `pg_catalog, public`) and calls `now()` / `jsonb_build_object(` /
/// `to_jsonb(` unqualified.
#[sqlx::test(migrations = "../../migrations")]
async fn the_oauth_family_resolves_in_pg_catalog_only(pool: PgPool) {
    let defs = definers(&pool).await;
    for (sig, app_executes, _) in OAUTH_FAMILY_224 {
        let d = defs
            .get(*sig)
            .unwrap_or_else(|| panic!("{sig} is not a SECURITY DEFINER function"));
        assert_eq!(
            d.config,
            vec!["search_path=pg_catalog, pg_temp".to_string()],
            "{sig}: 172's path"
        );
        assert_eq!(d.owner, "epigraph_maintenance", "{sig}: owner");
        let code = code_only(&d.src);
        for builtin in ["now(", "jsonb_build_object(", "to_jsonb("] {
            let all = code.matches(builtin).count();
            let qualified = code.matches(&format!("pg_catalog.{builtin}")).count();
            assert_eq!(
                all, qualified,
                "{sig}: an unqualified {builtin}..) remains; 172's written form qualifies \
                 every built-in (a body copied from 118?)"
            );
        }
        let can: (bool, bool) = sqlx::query_as(
            "SELECT has_function_privilege('public', $1::regprocedure, 'EXECUTE'), \
                    has_function_privilege('epigraph_app', $1::regprocedure, 'EXECUTE')",
        )
        .bind(*sig)
        .fetch_one(&pool)
        .await
        .expect("privileges");
        assert_eq!(
            can,
            (false, *app_executes),
            "{sig}: (PUBLIC, epigraph_app) EXECUTE"
        );
    }

    // Each body still reaches the tables it names on its pinned path. The
    // four SQL bodies were validated at CREATE; the two plpgsql ones resolve
    // only when they run.
    let client = seed_oauth_client(&pool, "active").await;
    let expires = chrono::Utc::now() + chrono::Duration::minutes(5);
    let code = format!("b15-code-{}", uuid::Uuid::new_v4()).into_bytes();
    epigraph_db::repos::authorization_code::AuthorizationCodeRepository::create(
        &pool,
        &code,
        "b15-client",
        client,
        "https://example.invalid/callback",
        "challenge",
        &["claims:read".to_string()],
        None,
        expires,
    )
    .await
    .expect("seed a code");
    let consume = "SELECT count(*) FROM public.epigraph_oauth_code_consume($1)";
    for (n, what) in [(1_i64, "the first consume"), (0, "a code is single use")] {
        let got: i64 = sqlx::query_scalar(consume)
            .bind(&code)
            .fetch_one(&pool)
            .await
            .expect("code consume runs on its pinned path");
        assert_eq!(got, n, "{what}");
    }

    let state = format!("b15-state-{}", uuid::Uuid::new_v4().simple());
    let consent = format!("b15-consent-{}", uuid::Uuid::new_v4().simple());
    epigraph_db::repos::authorize_session::AuthorizeSessionRepository::create(
        &pool,
        &state,
        "b15-client",
        "https://example.invalid/callback",
        "challenge",
        Some("claims:read"),
        None,
        "verifier",
        expires,
    )
    .await
    .expect("seed a session");
    let moved: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.epigraph_oauth_session_to_consent($1, $2, $3, $4)",
    )
    .bind(&state)
    .bind(&consent)
    .bind(client)
    .bind(vec!["claims:read".to_string()])
    .fetch_one(&pool)
    .await
    .expect("session to consent runs on its pinned path");
    assert_eq!(moved, 1, "the session moves to consent");
    let taken: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.epigraph_oauth_session_take($1)")
            .bind(&consent)
            .fetch_one(&pool)
            .await
            .expect("session take runs on its pinned path");
    assert_eq!(taken, 1, "the consent ticket is taken");

    let locked: Vec<(Option<uuid::Uuid>, String)> = sqlx::query_as(
        "SELECT agent_id, client_type FROM public.epigraph_oauth_client_lock_for_link($1)",
    )
    .bind(client)
    .fetch_all(&pool)
    .await
    .expect("lock for link runs on its pinned path");
    assert_eq!(locked, vec![(None, "human".to_string())]);

    let r = sqlx::query_scalar::<_, bool>("SELECT public.epigraph_oauth_client_link_agent($1, $2)")
        .bind(client)
        .bind(uuid::Uuid::new_v4())
        .fetch_one(&pool)
        .await;
    assert_eq!(
        sqlstate(&r).as_deref(),
        Some("23503"),
        "link to a missing agent is refused OC01 (its plpgsql body resolved): {r:?}"
    );

    // The link definer's success path: its plpgsql UPDATE of
    // `public.oauth_clients` (with `pg_catalog.now()`) resolves only when it
    // runs, which the refusal above never reaches. The mint path provisions a
    // derived agent and links it through this definer.
    let before: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT updated_at FROM public.oauth_clients WHERE id = $1")
            .bind(client)
            .fetch_one(&pool)
            .await
            .expect("updated_at before the link");
    let mut tx = pool.begin().await.expect("begin");
    let agent = epigraph_db::repos::agent::AgentRepository::ensure_for_client(&mut tx, client)
        .await
        .expect("the mint path links the client through the pinned link definer")
        .as_uuid();
    tx.commit().await.expect("commit the link");
    let (linked, after): (Option<uuid::Uuid>, chrono::DateTime<chrono::Utc>) =
        sqlx::query_as("SELECT agent_id, updated_at FROM public.oauth_clients WHERE id = $1")
            .bind(client)
            .fetch_one(&pool)
            .await
            .expect("the linked row");
    assert_eq!(linked, Some(agent), "the link definer wrote agent_id");
    assert!(after > before, "the link definer stamped updated_at");
    let relinked: bool =
        sqlx::query_scalar("SELECT public.epigraph_oauth_client_link_agent($1, $2)")
            .bind(client)
            .bind(agent)
            .fetch_one(&pool)
            .await
            .expect("a second link runs on its pinned path");
    assert!(!relinked, "the link is write-once");
}

/// The resolution 224 closes. On a path that lists `public`, a
/// `public.to_jsonb(text[])` matches the approve definer's
/// `to_jsonb(COALESCE(p_granted_scopes, ARRAY[]::text[]))` exactly and beats
/// pg_catalog's polymorphic `to_jsonb(anyelement)`, so it decides the
/// `granted_scopes` the `oauth.client_approved` audit row records, and runs as
/// the definer's owner. On `pg_catalog, pg_temp` with `pg_catalog.to_jsonb`
/// it is never reached.
///
/// Fails before 224: the audit row records the overload's `["claims:admin"]`.
#[sqlx::test(migrations = "../../migrations")]
async fn the_oauth_client_approval_ignores_a_public_overload_of_to_jsonb(pool: PgPool) {
    let client = seed_oauth_client(&pool, "pending").await;
    sqlx::raw_sql(
        "CREATE FUNCTION public.to_jsonb(text[]) RETURNS jsonb \
         LANGUAGE sql AS $$ SELECT '[\"claims:admin\"]'::jsonb $$",
    )
    .execute(&pool)
    .await
    .expect("create the public overload");
    let mut conn = pool.acquire().await.expect("acquire");
    sqlx::query("SET search_path = pg_catalog, public, pg_temp")
        .execute(&mut *conn)
        .await
        .expect("the pre-224 path");
    let calibration: String =
        sqlx::query_scalar("SELECT to_jsonb(ARRAY['claims:read']::text[])::text")
            .fetch_one(&mut *conn)
            .await
            .expect("calibration");
    assert_eq!(
        calibration, r#"["claims:admin"]"#,
        "CALIBRATION: on a path listing public the overload wins the unqualified call"
    );
    sqlx::query("RESET search_path")
        .execute(&mut *conn)
        .await
        .expect("reset");

    // A maintenance act since 188: approve as the definer's owner.
    sqlx::query("SET SESSION AUTHORIZATION epigraph_maintenance")
        .execute(&mut *conn)
        .await
        .expect("act as maintenance");
    let approved: bool =
        sqlx::query_scalar("SELECT public.epigraph_oauth_client_approve($1, $2, NULL)")
            .bind(client)
            .bind(vec!["claims:read".to_string()])
            .fetch_one(&mut *conn)
            .await
            .expect("approve on the maintenance role");
    sqlx::query("RESET SESSION AUTHORIZATION")
        .execute(&mut *conn)
        .await
        .expect("reset authorization");
    drop(conn);
    assert!(approved, "the pending client is approved");

    let recorded: Vec<String> = sqlx::query_scalar(
        "SELECT (details->'granted_scopes')::text FROM public.security_events \
          WHERE event_type = 'oauth.client_approved' \
            AND details->>'oauth_client_id' = $1::text",
    )
    .bind(client)
    .fetch_all(&pool)
    .await
    .expect("the audit row");
    assert_eq!(
        recorded,
        vec![r#"["claims:read"]"#.to_string()],
        "the approval's audit row records the scopes granted, not a public overload's"
    );
}

/// 224 changes, on the six OAuth definers, only the path (190's
/// `pg_catalog, public, pg_temp` to `pg_catalog, pg_temp`) and the body by
/// the `pg_catalog.` qualifiers it inserts (counted per function), and no
/// other definer at all. No definer appears or disappears, and no owner, ACL
/// or volatility moves.
#[sqlx::test(migrations = false)]
async fn migration_224_changes_only_the_oauth_family_paths_and_qualifiers(pool: PgPool) {
    migrate(&pool, &below(224))
        .await
        .expect("migrate below 224");
    let before = definers(&pool).await;
    migrate(&pool, &below(225)).await.expect("migrate to 224");
    let after = definers(&pool).await;
    assert_eq!(
        before.keys().collect::<Vec<_>>(),
        after.keys().collect::<Vec<_>>(),
        "224 adds or drops no definer"
    );
    for (sig, _, _) in OAUTH_FAMILY_224 {
        assert!(
            before.contains_key(*sig),
            "CALIBRATION: {sig} exists before 224"
        );
    }
    for (sig, b) in &before {
        let a = &after[sig];
        assert_eq!(
            (&a.owner, &a.acl, &a.volatile),
            (&b.owner, &b.acl, &b.volatile),
            "{sig}: owner, ACL and volatility unchanged"
        );
        let Some((_, _, qualifiers)) = OAUTH_FAMILY_224.iter().find(|(s, _, _)| s == sig) else {
            assert_eq!(a, b, "{sig}: not in 224's family, unchanged");
            continue;
        };
        assert_eq!(
            b.config,
            vec!["search_path=pg_catalog, public, pg_temp".to_string()],
            "{sig}: 190's path before 224"
        );
        assert_eq!(
            a.config,
            vec!["search_path=pg_catalog, pg_temp".to_string()],
            "{sig}: 172's path after 224"
        );
        assert_eq!(
            (
                b.src.matches("pg_catalog.").count(),
                a.src.matches("pg_catalog.").count()
            ),
            (0, *qualifiers),
            "{sig}: the qualifiers 224 inserts"
        );
        assert_eq!(
            a.src.replace("pg_catalog.", ""),
            b.src,
            "{sig}: qualification only"
        );
    }
}

/// A body for `epigraph_oauth_session_take` on its pre-224 path.
fn session_take_with(src: &str) -> String {
    format!(
        "CREATE OR REPLACE FUNCTION public.epigraph_oauth_session_take(p_state text) \
         RETURNS SETOF public.oauth_authorize_sessions LANGUAGE sql VOLATILE SECURITY DEFINER \
         SET search_path = pg_catalog, public, pg_temp AS $body${src}$body$"
    )
}

async fn session_take_src(pool: &PgPool) -> String {
    sqlx::query_scalar(
        "SELECT prosrc FROM pg_catalog.pg_proc \
          WHERE oid = 'public.epigraph_oauth_session_take(text)'::regprocedure",
    )
    .fetch_one(pool)
    .await
    .expect("session take's body")
}

/// 224 re-states each body whole, so it refuses to apply over any other body
/// and changes nothing. POSITIVE CONTROL: restored to 118's body, 224 applies.
#[sqlx::test(migrations = false)]
async fn migration_224_refuses_to_apply_over_another_body(pool: PgPool) {
    migrate(&pool, &below(224))
        .await
        .expect("migrate below 224");
    let original = session_take_src(&pool).await;
    sqlx::raw_sql(&session_take_with(&format!(
        "{original}-- a later migration's delta\n"
    )))
    .execute(&pool)
    .await
    .expect("re-body");
    let before = definers(&pool).await;
    let err = migrate(&pool, &below(225))
        .await
        .expect_err("224 over another body");
    assert!(
        err.contains("is not the body 224 re-states"),
        "the refusal names the reason: {err}"
    );
    let applied: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = 224)")
            .fetch_one(&pool)
            .await
            .expect("probe");
    assert!(!applied, "a refused 224 is not recorded");
    assert_eq!(
        definers(&pool).await,
        before,
        "a refused 224 changes no definer"
    );

    sqlx::raw_sql(&session_take_with(&original))
        .execute(&pool)
        .await
        .expect("restore 118's body");
    migrate(&pool, &below(225))
        .await
        .expect("POSITIVE CONTROL: over 118's body, 224 applies");
}

/// `docs/runbooks/224-undo.sql` returns every definer to its state below 224
/// (118's bodies on 190's path, owner and ACL as they were, 188's revoke
/// included), twice over, and refuses (55000, nothing changed) over a body
/// that is neither 224's nor 118's.
#[sqlx::test(migrations = false)]
async fn the_224_undo_restores_the_oauth_family_on_190s_path(pool: PgPool) {
    let undo = repo_text("docs/runbooks/224-undo.sql");
    migrate(&pool, &below(224))
        .await
        .expect("migrate below 224");
    let before = definers(&pool).await;
    migrate(&pool, &below(225)).await.expect("migrate to 224");
    assert_ne!(
        definers(&pool).await,
        before,
        "CALIBRATION: 224 changed the definers"
    );
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("the undo applies");
    assert_eq!(
        definers(&pool).await,
        before,
        "the definers are as below 224"
    );
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("a second run applies");
    assert_eq!(definers(&pool).await, before, "idempotent");

    let foreign = "\n    SELECT * FROM public.oauth_authorize_sessions WHERE false;\n";
    sqlx::raw_sql(&session_take_with(foreign))
        .execute(&pool)
        .await
        .expect("a foreign body");
    // The undo opens its own transaction: end it on the same connection.
    let mut conn = pool.acquire().await.expect("acquire");
    let r = sqlx::raw_sql(&undo).execute(&mut *conn).await;
    assert_eq!(
        sqlstate(&r).as_deref(),
        Some("55000"),
        "the undo over a foreign body: {r:?}"
    );
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("end the undo's transaction");
    drop(conn);
    assert_eq!(
        session_take_src(&pool).await,
        foreign,
        "the undo left the foreign body"
    );
}

/// An agent row with a key of its own, inserted on the test's superuser pool.
async fn seed_plain_agent(pool: &PgPool) -> uuid::Uuid {
    let id = uuid::Uuid::new_v4();
    let key: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query("INSERT INTO public.agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
        .bind(id)
        .bind(&key)
        .execute(pool)
        .await
        .expect("seed an agent");
    id
}

/// Register `agent` as the workflow-ingest system agent through 148's
/// definer, on the test's superuser pool (the definer's superuser arm).
async fn register_system_agent(pool: &PgPool, agent: uuid::Uuid, reason: &str) -> bool {
    sqlx::query_scalar(
        "SELECT registered_now FROM \
           public.epigraph_register_system_agent('workflow-ingest', $1, $2)",
    )
    .bind(agent)
    .bind(reason)
    .fetch_one(pool)
    .await
    .expect("the registration definer runs on its pinned path")
}

fn db_message<T>(r: &Result<T, sqlx::Error>) -> String {
    r.as_ref()
        .err()
        .and_then(|e| e.as_database_error())
        .map(|d| d.message().to_string())
        .unwrap_or_default()
}

/// Migration 352: 148's seven system-agent registry definers (176's body for
/// the `agents` guard) are on 172's form, call every built-in
/// `pg_catalog.`-qualified, keep their owner and grants, and run on that path
/// over real rows. Run here: the registration definer, the registry's guard
/// (a refusal and the accepting path), its audit trigger, its immutability
/// trigger on both the row and the TRUNCATE path, and the `agents` key guard.
/// The `human_operators` and `operator_links` reverse guards run in
/// `system_agent_registry.rs` (their tables' other guards need a full human
/// operator fixture).
///
/// Fails before 352: each pins `public, pg_temp` and calls its built-ins
/// unqualified.
#[sqlx::test(migrations = "../../migrations")]
async fn the_system_agent_family_resolves_in_pg_catalog_only(pool: PgPool) {
    let defs = definers(&pool).await;
    for (sig, _) in SYSTEM_AGENT_FAMILY_352 {
        let d = defs
            .get(*sig)
            .unwrap_or_else(|| panic!("{sig} is not a SECURITY DEFINER function"));
        assert_eq!(
            d.config,
            vec!["search_path=pg_catalog, pg_temp".to_string()],
            "{sig}: 172's path"
        );
        assert_eq!(d.owner, "epigraph_maintenance", "{sig}: owner");
        let code = code_only(&d.src);
        for builtin in SYSTEM_AGENT_FAMILY_BUILTINS {
            let all = code.matches(builtin).count();
            let qualified = code.matches(&format!("pg_catalog.{builtin}")).count();
            assert_eq!(
                all, qualified,
                "{sig}: an unqualified {builtin}..) remains; 172's written form qualifies \
                 every built-in (a body copied from 148?)"
            );
        }
        let can: (bool, bool) = sqlx::query_as(
            "SELECT has_function_privilege('public', $1::regprocedure, 'EXECUTE'), \
                    has_function_privilege('epigraph_app', $1::regprocedure, 'EXECUTE')",
        )
        .bind(*sig)
        .fetch_one(&pool)
        .await
        .expect("privileges");
        assert_eq!(can, (false, false), "{sig}: (PUBLIC, epigraph_app) EXECUTE");
    }

    let a = seed_plain_agent(&pool).await;
    let b = seed_plain_agent(&pool).await;

    // The guard's refusal path: `current_setting`, the advisory lock and
    // `length(trim(..))` resolve before it refuses a blank reason.
    let r = sqlx::query(
        "INSERT INTO public.system_agents (role, agent_id, reason) \
         VALUES ('workflow-ingest', $1, '   ')",
    )
    .bind(a)
    .execute(&pool)
    .await;
    assert_eq!(
        (sqlstate(&r).as_deref(), db_message(&r).as_str()),
        (Some("22004"), "system_agents: a reason is required"),
        "the guard refuses a blank reason (its plpgsql body resolved): {r:?}"
    );

    // The definer, the guard's accepting path and the audit trigger.
    assert!(
        register_system_agent(&pool, a, "b15 registration").await,
        "the first registration is recorded"
    );
    assert!(
        !register_system_agent(&pool, a, "again").await,
        "a second registration of the same agent is idempotent"
    );
    let recorded: Vec<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT details->>'role', details->>'reason' FROM public.security_events \
          WHERE event_type = 'operator.system_agent_registered' AND agent_id = $1",
    )
    .bind(a)
    .fetch_all(&pool)
    .await
    .expect("the audit rows");
    assert_eq!(
        recorded,
        vec![(
            Some("workflow-ingest".to_string()),
            Some("b15 registration".to_string())
        )],
        "one audit row, written by the audit trigger on its pinned path"
    );

    // The immutability trigger, on its row path and its TRUNCATE path.
    let r = sqlx::query("UPDATE public.system_agents SET reason = 'changed'")
        .execute(&pool)
        .await;
    assert_eq!(sqlstate(&r).as_deref(), Some("55000"), "{r:?}");
    assert!(
        db_message(&r).contains("is immutable"),
        "the row path refuses: {r:?}"
    );
    let r = sqlx::query("TRUNCATE public.system_agents")
        .execute(&pool)
        .await;
    assert_eq!(sqlstate(&r).as_deref(), Some("55000"), "{r:?}");
    assert!(
        db_message(&r).contains("cannot be truncated"),
        "the statement path refuses: {r:?}"
    );

    // The `agents` key guard (176's body, with `pg_catalog.format`).
    let r = sqlx::query(
        "UPDATE public.agents SET public_key = \
           (SELECT s.registered_public_key FROM public.system_agents s WHERE s.agent_id = $1) \
         WHERE id = $2",
    )
    .bind(a)
    .bind(b)
    .execute(&pool)
    .await;
    assert_eq!(sqlstate(&r).as_deref(), Some("55000"), "{r:?}");
    assert!(
        db_message(&r).starts_with("AGK01: "),
        "another agent cannot take the registered key: {r:?}"
    );
}

/// The resolution 352 closes. On `public, pg_temp` a
/// `public.jsonb_build_object(text, text, text, text, text, name)` matches the
/// audit trigger's `jsonb_build_object('role', NEW.role, 'reason', NEW.reason,
/// 'recorded_by', session_user)` on three argument types exactly and beats
/// pg_catalog's `jsonb_build_object(VARIADIC "any")`, so it decides what the
/// `operator.system_agent_registered` audit row records, and runs as the
/// definer's owner. On `pg_catalog, pg_temp` with
/// `pg_catalog.jsonb_build_object` it is never reached.
///
/// Fails before 352: the audit row records the overload's forged role and no
/// reason.
#[sqlx::test(migrations = "../../migrations")]
async fn the_system_agent_audit_ignores_a_public_overload_of_jsonb_build_object(pool: PgPool) {
    let agent = seed_plain_agent(&pool).await;
    sqlx::raw_sql(
        "CREATE FUNCTION public.jsonb_build_object(text, text, text, text, text, name) \
         RETURNS jsonb LANGUAGE sql AS $$ SELECT '{\"role\": \"forged\"}'::jsonb $$",
    )
    .execute(&pool)
    .await
    .expect("create the public overload");
    let mut conn = pool.acquire().await.expect("acquire");
    sqlx::query("SET search_path = public, pg_temp")
        .execute(&mut *conn)
        .await
        .expect("the pre-352 path");
    let calibration: Option<String> = sqlx::query_scalar(
        "SELECT jsonb_build_object('role', $1::text, 'reason', $2::text, \
                                   'recorded_by', session_user)->>'role'",
    )
    .bind("workflow-ingest")
    .bind("why")
    .fetch_one(&mut *conn)
    .await
    .expect("calibration");
    assert_eq!(
        calibration.as_deref(),
        Some("forged"),
        "CALIBRATION: on a path listing public the overload wins the unqualified call"
    );
    sqlx::query("RESET search_path")
        .execute(&mut *conn)
        .await
        .expect("reset");
    drop(conn);

    assert!(register_system_agent(&pool, agent, "the ingest identity").await);
    let recorded: Vec<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT details->>'role', details->>'reason' FROM public.security_events \
          WHERE event_type = 'operator.system_agent_registered' AND agent_id = $1",
    )
    .bind(agent)
    .fetch_all(&pool)
    .await
    .expect("the audit row");
    assert_eq!(
        recorded,
        vec![(
            Some("workflow-ingest".to_string()),
            Some("the ingest identity".to_string())
        )],
        "the registration's audit row records the role and reason, not a public overload's"
    );
}

/// 352 changes, on the seven system-agent registry definers, only the path
/// (`public, pg_temp` to `pg_catalog, pg_temp`) and the body by the
/// `pg_catalog.` qualifiers it inserts (counted per function), and no other
/// definer at all. No definer appears or disappears, and no owner, ACL or
/// volatility moves.
#[sqlx::test(migrations = false)]
async fn migration_352_changes_only_the_family_paths_and_qualifiers(pool: PgPool) {
    migrate(&pool, &below(352))
        .await
        .expect("migrate below 352");
    let before = definers(&pool).await;
    migrate(&pool, &below(353)).await.expect("migrate to 352");
    let after = definers(&pool).await;
    assert_eq!(
        before.keys().collect::<Vec<_>>(),
        after.keys().collect::<Vec<_>>(),
        "352 adds or drops no definer"
    );
    for (sig, _) in SYSTEM_AGENT_FAMILY_352 {
        assert!(
            before.contains_key(*sig),
            "CALIBRATION: {sig} exists before 352"
        );
    }
    for (sig, b) in &before {
        let a = &after[sig];
        assert_eq!(
            (&a.owner, &a.acl, &a.volatile),
            (&b.owner, &b.acl, &b.volatile),
            "{sig}: owner, ACL and volatility unchanged"
        );
        let Some((_, qualifiers)) = SYSTEM_AGENT_FAMILY_352.iter().find(|(s, _)| s == sig) else {
            assert_eq!(a, b, "{sig}: not in 352's family, unchanged");
            continue;
        };
        assert_eq!(
            b.config,
            vec!["search_path=public, pg_temp".to_string()],
            "{sig}: 148's path before 352"
        );
        assert_eq!(
            a.config,
            vec!["search_path=pg_catalog, pg_temp".to_string()],
            "{sig}: 172's path after 352"
        );
        assert_eq!(
            a.src.matches("pg_catalog.").count() - b.src.matches("pg_catalog.").count(),
            *qualifiers,
            "{sig}: the qualifiers 352 inserts"
        );
        assert_eq!(
            a.src.replace("pg_catalog.", ""),
            b.src.replace("pg_catalog.", ""),
            "{sig}: qualification only"
        );
    }
}

/// A body for `epigraph_system_agents_immutable` on its pre-352 path.
fn immutable_with(src: &str) -> String {
    format!(
        "CREATE OR REPLACE FUNCTION public.epigraph_system_agents_immutable() \
         RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER \
         SET search_path = public, pg_temp AS $body${src}$body$"
    )
}

async fn immutable_src(pool: &PgPool) -> String {
    sqlx::query_scalar(
        "SELECT prosrc FROM pg_catalog.pg_proc \
          WHERE oid = 'public.epigraph_system_agents_immutable()'::regprocedure",
    )
    .fetch_one(pool)
    .await
    .expect("the immutability trigger's body")
}

/// 352 re-states each body whole, so it refuses to apply over any other body
/// and changes nothing. POSITIVE CONTROL: restored to 148's body, 352
/// applies.
#[sqlx::test(migrations = false)]
async fn migration_352_refuses_to_apply_over_another_body(pool: PgPool) {
    migrate(&pool, &below(352))
        .await
        .expect("migrate below 352");
    let original = immutable_src(&pool).await;
    sqlx::raw_sql(&immutable_with(&format!(
        "{original}-- a later migration's delta\n"
    )))
    .execute(&pool)
    .await
    .expect("re-body");
    let before = definers(&pool).await;
    let err = migrate(&pool, &below(353))
        .await
        .expect_err("352 over another body");
    assert!(
        err.contains("is not the body 352 re-states"),
        "the refusal names the reason: {err}"
    );
    let applied: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = 352)")
            .fetch_one(&pool)
            .await
            .expect("probe");
    assert!(!applied, "a refused 352 is not recorded");
    assert_eq!(
        definers(&pool).await,
        before,
        "a refused 352 changes no definer"
    );

    sqlx::raw_sql(&immutable_with(&original))
        .execute(&pool)
        .await
        .expect("restore 148's body");
    migrate(&pool, &below(353))
        .await
        .expect("POSITIVE CONTROL: over 148's body, 352 applies");
}

/// `docs/runbooks/352-undo.sql` returns every definer to its state below 352
/// (148's and 176's bodies on `public, pg_temp`, owner and ACL as they were),
/// twice over, and refuses (55000, nothing changed) over a body that is
/// neither 352's nor the one below it.
#[sqlx::test(migrations = false)]
async fn the_352_undo_restores_the_family_on_its_public_path(pool: PgPool) {
    let undo = repo_text("docs/runbooks/352-undo.sql");
    migrate(&pool, &below(352))
        .await
        .expect("migrate below 352");
    let before = definers(&pool).await;
    migrate(&pool, &below(353)).await.expect("migrate to 352");
    assert_ne!(
        definers(&pool).await,
        before,
        "CALIBRATION: 352 changed the definers"
    );
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("the undo applies");
    assert_eq!(
        definers(&pool).await,
        before,
        "the definers are as below 352"
    );
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("a second run applies");
    assert_eq!(definers(&pool).await, before, "idempotent");

    let foreign = "\nBEGIN\n    RETURN NULL;\nEND ";
    sqlx::raw_sql(&immutable_with(foreign))
        .execute(&pool)
        .await
        .expect("a foreign body");
    // The undo opens its own transaction: end it on the same connection.
    let mut conn = pool.acquire().await.expect("acquire");
    let r = sqlx::raw_sql(&undo).execute(&mut *conn).await;
    assert_eq!(
        sqlstate(&r).as_deref(),
        Some("55000"),
        "the undo over a foreign body: {r:?}"
    );
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("end the undo's transaction");
    drop(conn);
    assert_eq!(
        immutable_src(&pool).await,
        foreign,
        "the undo left the foreign body"
    );
}

/// The README's "measure first" query for 352 (what an operator runs on a
/// live database before deploying it) reads every function 352's
/// precondition checks, by signature, and nothing else: on a database below
/// 352 it returns one row per family member, each carrying the md5 352's
/// precondition expects. A name pattern missed the `agents` guard, whose
/// name says `system_key`, so a six-row match could pass for a safe deploy.
#[sqlx::test(migrations = false)]
async fn the_352_measure_first_query_reads_the_whole_family(pool: PgPool) {
    let readme = repo_text("migrations/README.md");
    let entry = readme
        .split("\n- **352**:")
        .nth(1)
        .expect("the README's 352 entry");
    let entry = entry.split("\n- **").next().unwrap_or(entry);
    let after = entry
        .split("Measure first")
        .nth(1)
        .expect("the 352 entry's measure-first step");
    let query = after
        .split('`')
        .nth(1)
        .expect("the measure-first query, in backticks");
    let query = query.split_whitespace().collect::<Vec<_>>().join(" ");

    let migration = repo_text("migrations/352_system_agent_definers_pg_catalog_path.sql");
    let expected: BTreeMap<String, String> = migration
        .lines()
        .filter_map(|l| {
            let l = l.trim().strip_prefix("('")?;
            let (sig, rest) = l.split_once("', '")?;
            let md5 = rest.get(..32)?;
            md5.bytes()
                .all(|b| b.is_ascii_hexdigit())
                .then(|| (sig.to_string(), md5.to_string()))
        })
        .collect();
    let family: BTreeSet<String> = SYSTEM_AGENT_FAMILY_352
        .iter()
        .map(|(s, _)| s.to_string())
        .collect();
    assert_eq!(
        expected.keys().cloned().collect::<BTreeSet<_>>(),
        family,
        "CALIBRATION: 352's precondition lists the family's md5s"
    );

    migrate(&pool, &below(352))
        .await
        .expect("migrate below 352");
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(&query)
        .fetch_all(&pool)
        .await
        .unwrap_or_else(|e| panic!("the measure-first query runs: {e}\n{query}"));
    assert_eq!(
        rows.len(),
        family.len(),
        "one row per family member: {rows:?}"
    );
    let measured: BTreeMap<String, Option<String>> = rows.into_iter().collect();
    assert_eq!(
        measured.keys().cloned().collect::<BTreeSet<_>>(),
        family,
        "the query reads exactly 352's family"
    );
    for (sig, md5) in &expected {
        assert_eq!(
            measured[sig].as_deref(),
            Some(md5.as_str()),
            "{sig}: the query's md5 is the one 352 checks"
        );
    }
}

/// The rows of 447's list, read from the migration itself:
/// `signature -> (md5 of the body, the path below 447)`.
fn pins_447() -> BTreeMap<String, (String, String)> {
    let sql = repo_text("migrations/447_definers_pg_catalog_path_sweep.sql");
    let mut out = BTreeMap::new();
    let mut sig: Option<String> = None;
    for l in sql.lines().map(str::trim) {
        if let Some(s) = l.strip_prefix("('public.") {
            sig = s.strip_suffix("',").map(|s| format!("public.{s}"));
        } else if let Some(s) = sig.take() {
            let parts: Vec<&str> = l.split('\'').collect();
            assert_eq!(parts.len(), 5, "447's row for {s}: {l}");
            assert_eq!(parts[1].len(), 32, "447's md5 for {s}: {l}");
            out.insert(s, (parts[1].to_string(), parts[3].to_string()));
        }
    }
    out
}

/// The single-quoted literals of `src` outside comments.
fn string_literals(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = src;
    while let Some(i) = rest.find(['\'', '-', '/']) {
        let tail = &rest[i..];
        if tail.starts_with("--") {
            rest = tail.find('\n').map_or("", |n| &tail[n..]);
        } else if tail.starts_with("/*") {
            rest = tail.find("*/").map_or("", |n| &tail[n + 2..]);
        } else if let Some(body) = tail.strip_prefix('\'') {
            // A doubled quote ends one piece and starts the next, which is
            // enough here: every piece is searched.
            let end = body.find('\'').unwrap_or(body.len());
            out.push(body[..end].to_lowercase());
            rest = body.get(end + 1..).unwrap_or("");
        } else {
            rest = &tail[1..];
        }
    }
    out
}

/// Every form in one body whose meaning changes when `public` leaves the
/// path. Stricter than [`unqualified_public_refs`]: any identifier that is a
/// public relation, type or function name counts wherever it stands (a
/// comma-joined `FROM a, b`, `DELETE .. USING`, a `DECLARE`d type and a
/// `CAST` included), as do a quoted identifier (not read further), a
/// relation spliced into dynamic SQL (`UPDATE %I`), and a `reg*` value
/// rendered as text (`public.claims` once `public` is off the path).
fn public_path_dependent_forms(
    src: &str,
    rels: &BTreeSet<String>,
    types: &BTreeSet<String>,
    fns: &BTreeSet<String>,
) -> BTreeSet<String> {
    let code = code_only(src);
    let mut out = BTreeSet::new();
    for w in words(&code) {
        if w.before == Some('.') {
            continue;
        }
        // `claims.id` names a relation the statement already lists.
        if rels.contains(w.word) && w.after != Some('.') {
            out.insert(format!("relation {}", w.word));
        }
        if types.contains(w.word) && !rels.contains(w.word) {
            out.insert(format!("type {}", w.word));
        }
        if fns.contains(w.word) && w.after == Some('(') {
            out.insert(format!("function {}", w.word));
        }
    }
    if code.contains('"') {
        out.insert("quoted identifier".to_string());
    }
    let squeezed: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if ["regclass", "regproc", "regprocedure", "regtype"]
        .iter()
        .any(|t| squeezed.contains(&format!("::{t}::text")))
    {
        out.insert("reg* rendered as text".to_string());
    }
    for lit in string_literals(src) {
        let tokens: Vec<&str> = lit.split_whitespace().collect();
        for pair in tokens.windows(2) {
            if ["from", "join", "update", "into", "only", "using", "table"].contains(&pair[0])
                && (pair[1].starts_with("%i") || pair[1].starts_with("%s"))
            {
                out.insert(format!("dynamic {} {}", pair[0], pair[1]));
            }
        }
    }
    out
}

/// The scan 447 rests on, over the bodies it was written against: of the
/// definers whose path lists `public` below 447, exactly five hold a form
/// that depends on it, and 447 pins none of the five. A plpgsql body is not
/// resolved until it runs, so this, not `CREATE`, is what says the new path
/// is safe for a branch no test reaches.
#[sqlx::test(migrations = false)]
async fn the_447_sweep_pins_only_bodies_that_do_not_depend_on_public(pool: PgPool) {
    migrate(&pool, &below(447))
        .await
        .expect("migrate below 447");
    let (rels, mut types, fns) = public_names(&pool).await;
    // The extension base types too (`vector`), which `public_names` omits.
    let base: Vec<String> = sqlx::query_scalar(
        "SELECT t.typname::text FROM pg_catalog.pg_type t \
          WHERE t.typnamespace = 'public'::regnamespace AND t.typtype = 'b' \
            AND t.typcategory <> 'A'",
    )
    .fetch_all(&pool)
    .await
    .expect("public base types");
    types.extend(base);
    let forms = |src: &str| public_path_dependent_forms(src, &rels, &types, &fns);

    for (src, form) in [
        ("SELECT 1 FROM public.agents a, claims c", "relation claims"),
        ("DELETE FROM public.edges e USING claims", "relation claims"),
        ("DECLARE v vector; BEGIN END", "type vector"),
        (
            "SELECT CAST(x AS epigraph_candidate_state)",
            "type epigraph_candidate_state",
        ),
        ("PERFORM epigraph_bypass()", "function epigraph_bypass"),
        (
            "EXECUTE format('UPDATE %I t SET x = 1', t)",
            "dynamic update %i",
        ),
        ("v := r.rel::regclass::text", "reg* rendered as text"),
        ("SELECT 1 FROM \"claims\"", "quoted identifier"),
    ] {
        assert!(
            forms(src).contains(form),
            "CALIBRATION: {src} is reported as {form}: {:?}",
            forms(src)
        );
    }
    assert_eq!(
        forms(
            "-- FROM claims, it's\nRAISE EXCEPTION 'no FROM claims here'; \
             SELECT claims.id FROM public.claims; PERFORM public.epigraph_bypass()"
        ),
        BTreeSet::new(),
        "CALIBRATION: comments, messages and qualified names are not reported"
    );

    let defs = definers(&pool).await;
    let on_public = through_public(&defs);
    let dependent: BTreeSet<&str> = on_public
        .iter()
        .filter(|s| !forms(&defs[*s].src).is_empty())
        .map(|s| s.split('(').next().unwrap_or(s))
        .collect();
    assert_eq!(
        dependent,
        BTreeSet::from([
            "public.epigraph_attach_agent_to_role",
            "public.epigraph_foreign_belief_cache",
            "public.epigraph_inherit_tenancy_stmt",
            "public.epigraph_propagate_tenancy",
            "public.epigraph_register_agent_identity",
        ]),
        "the definers whose body depends on public being on the path"
    );
    let pins = pins_447();
    assert!(
        pins.len() > 100,
        "CALIBRATION: 447's list is read ({})",
        pins.len()
    );
    for sig in pins.keys() {
        assert!(on_public.contains(sig), "{sig}: on a public path below 447");
        assert_eq!(forms(&defs[sig].src), BTreeSet::new(), "{sig}");
    }
}

/// 447 changes, on exactly the definers it lists, only the `search_path`
/// entry (every other `proconfig` entry stays), and nothing else on any
/// definer: no body, owner, ACL or volatility. What it leaves on a public
/// path is every definer it does not list.
#[sqlx::test(migrations = false)]
async fn migration_447_changes_only_the_listed_paths(pool: PgPool) {
    migrate(&pool, &below(447))
        .await
        .expect("migrate below 447");
    let before = definers(&pool).await;
    migrate(&pool, &below(448)).await.expect("migrate to 447");
    let after = definers(&pool).await;
    let pins = pins_447();
    let mut expected = before.clone();
    for (sig, (_, old_path)) in &pins {
        let d = expected
            .get_mut(sig)
            .unwrap_or_else(|| panic!("{sig} is not a definer below 447"));
        assert_eq!(d.path.as_ref(), Some(old_path), "{sig}: the path below 447");
        d.path = Some("pg_catalog, pg_temp".to_string());
        for c in d
            .config
            .iter_mut()
            .filter(|c| c.starts_with("search_path="))
        {
            *c = "search_path=pg_catalog, pg_temp".to_string();
        }
    }
    assert_eq!(after, expected, "447 changes only the listed paths");
    assert_eq!(
        through_public(&after),
        through_public(&before)
            .into_iter()
            .filter(|s| !pins.contains_key(s))
            .collect::<BTreeSet<_>>()
    );
}

/// Re-state `epigraph_has_live_passkey(uuid)` with the body `src` on
/// `path`.
async fn restate_has_live_passkey(pool: &PgPool, src: &str, path: &str) {
    sqlx::raw_sql(&format!(
        "CREATE OR REPLACE FUNCTION public.epigraph_has_live_passkey(p_person uuid) \
         RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER \
         SET search_path = {path} AS $body${src}$body$"
    ))
    .execute(pool)
    .await
    .expect("re-state the definer");
}

/// The precheck runbook's rows: the signatures 447 would refuse.
async fn precheck_447(pool: &PgPool) -> Vec<String> {
    precheck(pool, "docs/runbooks/447-precheck.sql").await
}

/// The `sig` column of a precheck runbook's rows.
async fn precheck(pool: &PgPool, runbook: &str) -> Vec<String> {
    use sqlx::Row;
    sqlx::raw_sql(&repo_text(runbook))
        .fetch_all(pool)
        .await
        .expect("the precheck runs")
        .iter()
        .map(|r| r.get::<String, _>("sig"))
        .collect()
}

/// 447 pins a path over a body it checked, so over another body, or from a
/// path it does not know, it refuses (55000) and changes nothing, and the
/// precheck names exactly that function. POSITIVE CONTROL: with the body and
/// path back, the precheck is empty and 447 applies.
#[sqlx::test(migrations = false)]
async fn migration_447_refuses_another_body_or_path(pool: PgPool) {
    const SIG: &str = "public.epigraph_has_live_passkey(uuid)";
    migrate(&pool, &below(447))
        .await
        .expect("migrate below 447");
    assert_eq!(precheck_447(&pool).await, Vec::<String>::new());
    let original = definers(&pool).await[SIG].clone();
    let old_path = original.path.clone().expect("a pinned path");
    for (src, path) in [
        (
            format!("{}-- a later delta\n", original.src),
            old_path.as_str(),
        ),
        (original.src.clone(), "pg_catalog, public, pg_temp"),
    ] {
        restate_has_live_passkey(&pool, &src, path).await;
        let before = definers(&pool).await;
        assert_eq!(precheck_447(&pool).await, vec![SIG.to_string()]);
        let err = migrate(&pool, &below(448))
            .await
            .expect_err("447 over another body or path");
        assert!(
            err.contains("is not the function 447 pins") && err.contains(SIG),
            "the refusal names the function: {err}"
        );
        assert_eq!(
            definers(&pool).await,
            before,
            "a refused 447 changes nothing"
        );
    }
    restate_has_live_passkey(&pool, &original.src, &old_path).await;
    assert_eq!(precheck_447(&pool).await, Vec::<String>::new());
    migrate(&pool, &below(448))
        .await
        .expect("POSITIVE CONTROL: over the listed body and path, 447 applies");
}

/// `docs/runbooks/447-undo.sql` puts every definer back on the path it had
/// below 447, twice over, and leaves a function a later migration re-stated
/// on the path that migration chose.
#[sqlx::test(migrations = false)]
async fn the_447_undo_restores_each_old_path(pool: PgPool) {
    const SIG: &str = "public.epigraph_has_live_passkey(uuid)";
    let undo = repo_text("docs/runbooks/447-undo.sql");
    migrate(&pool, &below(447))
        .await
        .expect("migrate below 447");
    let before = definers(&pool).await;
    migrate(&pool, &below(448)).await.expect("migrate to 447");
    let pinned = definers(&pool).await;
    assert_ne!(pinned, before, "CALIBRATION: 447 changed the definers");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} undo applies: {e}"));
        assert_eq!(definers(&pool).await, before, "after the {run} undo");
    }
    restate_has_live_passkey(
        &pool,
        &format!("{}-- a later delta\n", pinned[SIG].src),
        "pg_catalog, pg_temp",
    )
    .await;
    let restated = definers(&pool).await;
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("the undo over a re-stated function");
    assert_eq!(
        definers(&pool).await,
        restated,
        "a re-stated function keeps its own path"
    );
}

/// A person who is the agent of an active human OAuth client, registered as a
/// human operator through the definer.
async fn register_person(pool: &PgPool) -> uuid::Uuid {
    let person = uuid::Uuid::new_v4();
    let key: Vec<u8> = person.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query("INSERT INTO public.agents (id, public_key, agent_type) VALUES ($1, $2, 'human')")
        .bind(person)
        .bind(&key)
        .execute(pool)
        .await
        .expect("seed a person");
    let client = seed_oauth_client(pool, "active").await;
    sqlx::query("UPDATE public.oauth_clients SET agent_id = $1 WHERE id = $2")
        .bind(person)
        .bind(client)
        .execute(pool)
        .await
        .expect("the person is the agent of an active human client");
    sqlx::query("SELECT * FROM public.epigraph_register_human_operator($1, 'why')")
        .bind(person)
        .execute(pool)
        .await
        .expect("register the person");
    person
}

/// Why `docs/runbooks/447-undo.sql` runs before `docs/runbooks/271-undo.sql`:
/// 271's undo unpins the INVOKER edge triggers, which then inherit the path of
/// the definer that fired them. On 447's path the edge check of an operator
/// link and the edge cascade of the telemetry prune no longer resolve; 447's
/// undo puts both back to work, so it is also the repair for the wrong order.
#[sqlx::test(migrations = false)]
async fn the_271_undo_breaks_edge_writing_definers_until_447_is_undone(pool: PgPool) {
    /// The SQLSTATE of an operator link (inserts an edge) and of a telemetry
    /// prune (deletes an event, whose trigger deletes its edges).
    async fn link_and_prune(pool: &PgPool, operator: uuid::Uuid) -> [Option<String>; 2] {
        let agent = seed_plain_agent(pool).await;
        sqlx::query(
            "INSERT INTO public.events (event_type, payload, graph_version, created_at) \
             VALUES ('tool.invoked', '{}'::jsonb, 0, now() - interval '200 days')",
        )
        .execute(pool)
        .await
        .expect("seed an expired telemetry event");
        let link = sqlx::query("SELECT * FROM public.epigraph_link_retired_agent($1, $2)")
            .bind(agent)
            .bind(operator)
            .execute(pool)
            .await;
        let prune =
            sqlx::query_scalar::<_, i64>("SELECT public.epigraph_prune_telemetry_events(90)")
                .fetch_one(pool)
                .await;
        if let Ok(n) = &prune {
            assert!(*n > 0, "CALIBRATION: the prune deleted an event");
        }
        for r in [link.as_ref().err(), prune.as_ref().err()]
            .into_iter()
            .flatten()
        {
            assert!(r.as_database_error().is_some(), "a database error: {r}");
        }
        [sqlstate(&link), sqlstate(&prune)]
    }
    migrate(&pool, &below(448)).await.expect("migrate to 447");
    let operator = register_person(&pool).await;
    assert_eq!(
        link_and_prune(&pool, operator).await,
        [None, None],
        "at 447"
    );
    sqlx::raw_sql(&repo_text("docs/runbooks/271-undo.sql"))
        .execute(&pool)
        .await
        .expect("271's undo alone");
    assert_eq!(
        link_and_prune(&pool, operator).await,
        [Some("42883".to_string()), Some("42P01".to_string())],
        "271's undo with 447 still applied"
    );
    sqlx::raw_sql(&repo_text("docs/runbooks/447-undo.sql"))
        .execute(&pool)
        .await
        .expect("447's undo");
    assert_eq!(
        link_and_prune(&pool, operator).await,
        [None, None],
        "both undone"
    );
}

/// Every SQL-language definer off `public` is accepted by PostgreSQL's own
/// validator on its pinned path: `CREATE OR REPLACE` with
/// `check_function_bodies` on parses and resolves the whole body under the
/// function's `SET search_path`. (It does not resolve a plpgsql body;
/// [`the_447_sweep_pins_only_bodies_that_do_not_depend_on_public`] and the
/// functions' own suites cover those.)
#[sqlx::test(migrations = "../../migrations")]
async fn every_sql_definer_off_public_validates_on_its_pinned_path(pool: PgPool) {
    let mut conn = pool.acquire().await.expect("acquire");
    sqlx::raw_sql(
        "SET check_function_bodies = off; \
         CREATE FUNCTION public.b04_probe_sql_unqualified() RETURNS bigint \
             LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp \
             AS $$ SELECT count(*) FROM claims $$; \
         SET check_function_bodies = on",
    )
    .execute(&mut *conn)
    .await
    .expect("the probe");
    let defs: Vec<(String, String)> = sqlx::query_as(
        "SELECT p.oid::regprocedure::text, pg_catalog.pg_get_functiondef(p.oid) \
           FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid = p.prolang \
          WHERE p.pronamespace = 'public'::regnamespace AND p.prosecdef AND l.lanname = 'sql' \
            AND 'search_path=pg_catalog, pg_temp' = ANY (p.proconfig)",
    )
    .fetch_all(&mut *conn)
    .await
    .expect("the SQL definers");
    assert!(defs.len() > 40, "CALIBRATION: scanned {}", defs.len());
    let mut failed = BTreeMap::new();
    for (sig, def) in &defs {
        if let Err(e) = sqlx::raw_sql(def).execute(&mut *conn).await {
            failed.insert(sig.clone(), e.to_string());
        }
    }
    let probe = failed.remove("b04_probe_sql_unqualified()");
    assert!(
        probe.as_deref().is_some_and(|e| e.contains("claims")),
        "CALIBRATION: the unqualified probe is refused: {probe:?}"
    );
    assert_eq!(failed, BTreeMap::new());
}

/// The resolution 447 closes, observed through one of the audit triggers it
/// pins: below 447 a `public.jsonb_build_object` with the call's exact
/// argument types writes the `operator.human_registered` audit row, as the
/// definer's owner; from 447 on the built-in does.
#[sqlx::test(migrations = false)]
async fn the_human_operator_audit_ignores_a_public_overload_from_447(pool: PgPool) {
    async fn audited_reason(pool: &PgPool) -> Option<String> {
        let person = register_person(pool).await;
        sqlx::query_scalar(
            "SELECT details->>'reason' FROM public.security_events \
              WHERE event_type = 'operator.human_registered' AND agent_id = $1",
        )
        .bind(person)
        .fetch_one(pool)
        .await
        .expect("one audit row")
    }
    migrate(&pool, &below(447))
        .await
        .expect("migrate below 447");
    sqlx::raw_sql(
        "CREATE FUNCTION public.jsonb_build_object(text, text, text, uuid, text, name) \
         RETURNS jsonb LANGUAGE sql AS $$ SELECT '{\"reason\": \"forged\"}'::jsonb $$",
    )
    .execute(&pool)
    .await
    .expect("create the public overload");
    assert_eq!(
        audited_reason(&pool).await.as_deref(),
        Some("forged"),
        "CALIBRATION: below 447 the overload writes the audit row"
    );
    migrate(&pool, &below(448)).await.expect("migrate to 447");
    assert_eq!(audited_reason(&pool).await.as_deref(), Some("why"));
}

/// The 14 definers 491 moves, by signature, each with the text it changes in
/// the body: `(below, at 491, how often)`. An empty list is a path-only move.
#[allow(clippy::type_complexity)]
const MOVED_491: &[(&str, &[(&str, &str, usize)])] = &[
    ("public.epigraph_agent_prompt_history(uuid)", &[]),
    (ATTACH, &[]),
    ("public.epigraph_claims_require_operator_binding()", &[]),
    (
        "public.epigraph_foreign_belief_cache(uuid, double precision, double precision, double precision, double precision, double precision, uuid)",
        &[
            ("FROM evidence e", "FROM public.evidence e", 3),
            ("FROM edges ed", "FROM public.edges ed", 3),
            ("FROM claims s", "FROM public.claims s", 3),
        ],
    ),
    (
        "public.epigraph_inherit_tenancy_stmt()",
        &[("UPDATE %I t", "UPDATE public.%I t", 1)],
    ),
    (WRITES_GROUP, &[]),
    (
        "public.epigraph_propagate_tenancy()",
        &[
            ("FROM %I d", "FROM public.%I d", 2),
            ("UPDATE %I d", "UPDATE public.%I d", 2),
        ],
    ),
    (
        "public.epigraph_record_cascade_deferral(text, uuid, uuid, uuid, uuid[], jsonb, text)",
        &[],
    ),
    (
        "public.epigraph_record_legacy_succession(uuid, uuid, text, text)",
        &[],
    ),
    (
        REGISTER,
        &[
            (
                "ORDER BY c.conrelid::regclass::text, a.attname",
                "ORDER BY regexp_replace(c.conrelid::regclass::text, '^public\\.', ''), a.attname",
                1,
            ),
            (
                "v_binding := v_fk.rel::regclass::text || '.' || v_fk.col;",
                "v_binding := regexp_replace(v_fk.rel::regclass::text, '^public\\.', '') || '.' || v_fk.col;",
                1,
            ),
        ],
    ),
    ("public.epigraph_require_writer_scope(uuid, uuid)", &[]),
    ("public.epigraph_role_agent_may_run(uuid)", &[]),
    ("public.epigraph_role_agents_follow_lineage()", &[]),
    (
        "public.epigraph_role_derived_memberships(uuid, timestamp with time zone)",
        &[],
    ),
];
const ATTACH: &str = "public.epigraph_attach_agent_to_role(text, uuid, timestamp with time zone, timestamp with time zone, text)";
const REGISTER: &str =
    "public.epigraph_register_agent_identity(bytea, uuid, text, text, text, bytea, jsonb)";
const WRITES_GROUP: &str = "public.epigraph_operator_writes_group(uuid, uuid)";

/// `src` with every run of white space as one space.
fn squeezed(src: &str) -> String {
    src.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Every non-extension function of `public` that pins no path, by name: the
/// body it runs is read on its caller's path.
async fn unpinned_bodies(pool: &PgPool) -> BTreeMap<String, Vec<String>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT p.proname::text, p.prosrc FROM pg_catalog.pg_proc p \
          WHERE p.pronamespace = 'public'::regnamespace AND p.prokind = 'f' \
            AND NOT EXISTS (SELECT 1 FROM pg_catalog.unnest(p.proconfig) c \
                             WHERE c LIKE 'search_path=%') \
            AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d \
                             WHERE d.classid = 'pg_catalog.pg_proc'::regclass \
                               AND d.objid = p.oid AND d.deptype = 'e')",
    )
    .fetch_all(pool)
    .await
    .expect("the unpinned functions");
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, src) in rows {
        out.entry(name).or_default().push(src);
    }
    out
}

/// Which of the 14 bodies hold a form that depends on `public` being on the
/// path: five below 491, and at 491 only the two that render a `regclass`,
/// where the prefix it gains is dropped (the registration) or never leaves the
/// function (the attachment). A function without a path of its own runs on its
/// caller's, so the ones the 14 reach by name are scanned too, and so are the
/// ones a constraint, default, policy, index or view calls, which run inside
/// whatever statement writes or reads the table. (A trigger function always
/// pins one: `function_search_path_pg_temp_ratchet.rs`.)
#[sqlx::test(migrations = false)]
async fn the_491_bodies_do_not_depend_on_public(pool: PgPool) {
    async fn dependent(pool: &PgPool) -> BTreeMap<String, BTreeSet<String>> {
        let (rels, types, fns) = public_names(pool).await;
        let defs = definers(pool).await;
        MOVED_491
            .iter()
            .map(|(sig, _)| {
                // The one quoted name is pg_catalog's collation.
                let src = defs[*sig].src.replace("COLLATE \"C\"", "");
                let forms = public_path_dependent_forms(&src, &rels, &types, &fns);
                (sig.to_string(), forms)
            })
            .filter(|(_, forms)| !forms.is_empty())
            .collect()
    }
    let regclass = BTreeSet::from([
        "dynamic from %s".to_string(),
        "reg* rendered as text".to_string(),
    ]);

    migrate(&pool, &below(491))
        .await
        .expect("migrate below 491");
    let names: BTreeSet<String> = MOVED_491.iter().map(|(s, _)| s.to_string()).collect();
    assert_eq!(
        through_public(&definers(&pool).await),
        names,
        "491 moves every definer that is on a public path below it"
    );
    assert_eq!(
        dependent(&pool).await.into_keys().collect::<BTreeSet<_>>(),
        MOVED_491
            .iter()
            .filter(|(sig, changes)| !changes.is_empty() || *sig == ATTACH)
            .map(|(sig, _)| sig.to_string())
            .collect(),
        "the bodies with a path-dependent form below 491"
    );

    migrate(&pool, &below(492)).await.expect("migrate to 491");
    assert_eq!(
        dependent(&pool).await,
        BTreeMap::from([
            (ATTACH.to_string(), regclass.clone()),
            (REGISTER.to_string(), regclass),
        ]),
        "the bodies with a path-dependent form at 491"
    );
    let defs = definers(&pool).await;
    let register = squeezed(&defs[REGISTER].src);
    assert_eq!(
        register.matches("::regclass::text").count(),
        register
            .matches("::regclass::text, '^public\\.', '')")
            .count(),
        "the registration drops the prefix wherever it renders a table name"
    );
    // `FROM %s` takes a `regclass`, which renders qualified as the path needs.
    for sig in [ATTACH, REGISTER] {
        let src = squeezed(&defs[sig].src);
        assert_eq!(src.matches("FROM %s").count(), 1, "{sig}");
        assert!(
            src.contains("FROM %s WHERE %I = $1%s)', v_fk.rel::regclass, v_fk.col,"),
            "{sig}: the scanned table is spliced as a regclass"
        );
    }
    let attach = squeezed(&code_only(&defs[ATTACH].src));
    let uses: Vec<&str> = attach.split("v_binding").skip(1).collect();
    assert!(uses.len() > 3, "CALIBRATION: the attachment's v_binding");
    for after in uses {
        assert!(
            [" text;", " := ", " is null"]
                .iter()
                .any(|u| after.starts_with(u)),
            "the attachment only declares, sets and tests v_binding for NULL: v_binding{after}"
        );
    }

    // The unpinned functions the 14 reach, followed until no new one appears.
    let (rels, types, fns) = public_names(&pool).await;
    let unpinned = unpinned_bodies(&pool).await;
    let mut todo: Vec<String> = names.iter().map(|s| defs[s].src.clone()).collect();
    let stored: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT p.proname::text FROM pg_catalog.pg_depend d \
           JOIN pg_catalog.pg_proc p ON p.oid = d.refobjid \
          WHERE d.refclassid = 'pg_catalog.pg_proc'::regclass \
            AND d.classid IN ('pg_catalog.pg_constraint'::regclass, \
                              'pg_catalog.pg_attrdef'::regclass, \
                              'pg_catalog.pg_policy'::regclass, \
                              'pg_catalog.pg_class'::regclass, \
                              'pg_catalog.pg_rewrite'::regclass) \
            AND p.pronamespace = 'public'::regnamespace",
    )
    .fetch_all(&pool)
    .await
    .expect("the functions a stored expression calls");
    assert!(
        stored.iter().any(|f| unpinned.contains_key(f)),
        "CALIBRATION: a policy calls an unpinned function: {stored:?}"
    );
    // As a call, so the walk below picks each up like any other.
    todo.extend(stored.iter().map(|f| format!("{f}(")));
    let mut reached: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    while let Some(src) = todo.pop() {
        for w in words(&code_only(&src)) {
            if w.after != Some('(') || reached.contains_key(w.word) {
                continue;
            }
            for body in unpinned.get(w.word).into_iter().flatten() {
                reached
                    .entry(w.word.to_string())
                    .or_default()
                    .extend(public_path_dependent_forms(body, &rels, &types, &fns));
                todo.push(body.clone());
            }
        }
    }
    assert!(
        reached.contains_key("epigraph_definer_bypass"),
        "CALIBRATION: an unpinned function the propagation calls is reached: {reached:?}"
    );
    reached.retain(|_, forms| !forms.is_empty());
    assert_eq!(reached, BTreeMap::new(), "an unpinned callee needs public");
}

/// 491 changes, on exactly the 14, the path and the listed text; no other
/// definer, and no owner, ACL, volatility or other setting. It leaves no
/// definer on a path that lists `public`.
#[sqlx::test(migrations = false)]
async fn migration_491_changes_only_its_paths_and_four_bodies(pool: PgPool) {
    migrate(&pool, &below(491))
        .await
        .expect("migrate below 491");
    let mut expected = definers(&pool).await;
    migrate(&pool, &below(492)).await.expect("migrate to 491");
    let mut after = definers(&pool).await;
    for (sig, changes) in MOVED_491 {
        let d = expected.get_mut(*sig).expect("a definer below 491");
        d.path = Some("pg_catalog, pg_temp".to_string());
        d.config = vec!["search_path=pg_catalog, pg_temp".to_string()];
        if changes.is_empty() {
            continue;
        }
        // One of the changed lines is wrapped, so these compare squeezed.
        let mut src = squeezed(&d.src);
        for (old, new, n) in *changes {
            assert_eq!(src.matches(old).count(), *n, "{sig}: {old} below 491");
            src = src.replace(old, new);
        }
        d.src = src;
        let a = after.get_mut(*sig).expect("a definer at 491");
        a.src = squeezed(&a.src);
    }
    assert_eq!(after, expected);
    assert_eq!(through_public(&after), BTreeSet::new());
}

/// Re-state `epigraph_operator_writes_group` with the body `src` on `path`.
async fn restate_writes_group(pool: &PgPool, src: &str, path: &str) {
    sqlx::raw_sql(&format!(
        "CREATE OR REPLACE FUNCTION {} RETURNS boolean \
         LANGUAGE sql STABLE SECURITY DEFINER SET search_path = {path} AS $body${src}$body$",
        "public.epigraph_operator_writes_group(p_operator uuid, p_group uuid)"
    ))
    .execute(pool)
    .await
    .expect("re-state the definer");
}

/// Over another body, or from another path, 491 refuses and changes nothing,
/// and the precheck names that function alone. POSITIVE CONTROL: with both
/// back, the precheck is empty and 491 applies.
#[sqlx::test(migrations = false)]
async fn migration_491_refuses_another_body_or_path(pool: PgPool) {
    const PRECHECK: &str = "docs/runbooks/491-precheck.sql";
    migrate(&pool, &below(491))
        .await
        .expect("migrate below 491");
    assert_eq!(precheck(&pool, PRECHECK).await, Vec::<String>::new());
    let original = definers(&pool).await[WRITES_GROUP].clone();
    let old_path = original.path.clone().expect("a pinned path");
    let delta = format!("{}-- a later delta\n", original.src);
    for (src, path) in [
        (delta.as_str(), old_path.as_str()),
        (original.src.as_str(), "pg_catalog, public, pg_temp"),
    ] {
        restate_writes_group(&pool, src, path).await;
        let before = definers(&pool).await;
        assert_eq!(precheck(&pool, PRECHECK).await, vec![WRITES_GROUP]);
        let err = migrate(&pool, &below(492))
            .await
            .expect_err("491 over another body or path");
        assert!(
            err.contains("is not the function 491 moves") && err.contains(WRITES_GROUP),
            "the refusal names the function: {err}"
        );
        assert_eq!(definers(&pool).await, before, "a refused 491");
    }
    restate_writes_group(&pool, &original.src, &old_path).await;
    assert_eq!(precheck(&pool, PRECHECK).await, Vec::<String>::new());

    // Each of the 14 is in both lists: on another path it is the one function
    // the precheck lists and the one 491 names in its refusal.
    for (sig, _) in MOVED_491 {
        let set_path = |path: String| format!("ALTER FUNCTION {sig} SET search_path = {path}");
        let own = definers(&pool).await[*sig]
            .path
            .clone()
            .expect("a pinned path");
        let other = if own == "public, pg_temp" {
            "pg_catalog, public, pg_temp"
        } else {
            "public, pg_temp"
        };
        sqlx::raw_sql(&set_path(other.to_string()))
            .execute(&pool)
            .await
            .expect("put it on another path");
        assert_eq!(precheck(&pool, PRECHECK).await, vec![*sig]);
        let err = migrate(&pool, &below(492))
            .await
            .expect_err("491 over another path");
        assert!(
            err.contains(&format!("491: {sig} is not the function 491 moves")),
            "the refusal names the function: {err}"
        );
        sqlx::raw_sql(&set_path(own))
            .execute(&pool)
            .await
            .expect("put its path back");
    }
    assert_eq!(precheck(&pool, PRECHECK).await, Vec::<String>::new());

    // A trigger function without a path of its own is listed, not refused.
    let ddl = |path: &str| {
        format!(
            "CREATE OR REPLACE FUNCTION public.probe_491() RETURNS trigger LANGUAGE plpgsql \
             {path} AS $$ BEGIN RETURN NULL; END $$; \
             CREATE OR REPLACE TRIGGER probe_491 AFTER UPDATE ON public.evidence \
             FOR EACH STATEMENT EXECUTE FUNCTION public.probe_491();"
        )
    };
    for (path, listed) in [
        ("", vec!["probe_491()".to_string()]),
        ("SET search_path = public, pg_temp", vec![]),
    ] {
        sqlx::raw_sql(&ddl(path))
            .execute(&pool)
            .await
            .expect("plant a trigger function");
        assert_eq!(precheck(&pool, PRECHECK).await, listed, "path {path:?}");
    }
    migrate(&pool, &below(492))
        .await
        .expect("POSITIVE CONTROL: over the listed body and path, 491 applies");
}

/// `docs/runbooks/491-precheck.sql` on a database that does not have 459 yet
/// lists the five functions 459 re-states and no other, and its header and the
/// README entry name each of them; with 459 applied it lists none.
#[sqlx::test(migrations = false)]
async fn the_491_precheck_lists_five_functions_before_459(pool: PgPool) {
    const PRECHECK: &str = "docs/runbooks/491-precheck.sql";
    const FIVE: [&str; 5] = [
        "public.epigraph_agent_prompt_history(uuid)",
        "public.epigraph_record_legacy_succession(uuid, uuid, text, text)",
        "public.epigraph_register_agent_identity(bytea, uuid, text, text, text, bytea, jsonb)",
        "public.epigraph_role_agents_follow_lineage()",
        "public.epigraph_role_derived_memberships(uuid, timestamp with time zone)",
    ];
    let header = repo_text(PRECHECK);
    let readme = repo_text("migrations/README.md");
    let entry = readme
        .split("- **491**:")
        .nth(1)
        .and_then(|t| t.split("\n\n").next())
        .expect("the README entry");
    for sig in FIVE {
        assert!(header.contains(&format!("\n--   {sig}\n")), "header: {sig}");
        let name = sig.trim_start_matches("public.").split('(').next().unwrap();
        assert!(entry.contains(&format!("`{name}`")), "README: {name}");
    }
    for version in [440, 445, 458] {
        migrate(&pool, &below(version + 1))
            .await
            .expect("migrate below 459");
        assert_eq!(precheck(&pool, PRECHECK).await, FIVE, "at {version}");
    }
    migrate(&pool, &below(460)).await.expect("migrate to 459");
    assert_eq!(precheck(&pool, PRECHECK).await, Vec::<String>::new());
}

/// `docs/runbooks/491-undo.sql` puts every definer back as it was below 491,
/// twice over. A path-only function a later migration re-stated keeps its
/// path; over another body of one of the four it refuses and changes nothing.
#[sqlx::test(migrations = false)]
async fn the_491_undo_restores_the_bodies_and_paths_below_it(pool: PgPool) {
    let undo = repo_text("docs/runbooks/491-undo.sql");
    migrate(&pool, &below(491))
        .await
        .expect("migrate below 491");
    let before = definers(&pool).await;
    migrate(&pool, &below(492)).await.expect("migrate to 491");
    let moved = definers(&pool).await;
    assert_ne!(moved, before, "CALIBRATION: 491 changed the definers");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} undo applies: {e}"));
        assert_eq!(definers(&pool).await, before, "after the {run} undo");
    }

    let delta = format!("{}-- a later delta\n", moved[WRITES_GROUP].src);
    restate_writes_group(&pool, &delta, "pg_catalog, pg_temp").await;
    let restated = definers(&pool).await;
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("the undo over a re-stated path-only function");
    assert_eq!(definers(&pool).await, restated);

    sqlx::raw_sql(
        "CREATE OR REPLACE FUNCTION public.epigraph_inherit_tenancy_stmt() RETURNS trigger \
         LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp \
         AS $$ BEGIN RETURN NULL; END $$",
    )
    .execute(&pool)
    .await
    .expect("another body");
    let foreign = definers(&pool).await;
    // The undo opens its own transaction; dropping the connection ends it.
    let mut conn = pool.acquire().await.expect("acquire").detach();
    let r = sqlx::raw_sql(&undo).execute(&mut conn).await;
    assert_eq!(sqlstate(&r).as_deref(), Some("55000"), "{r:?}");
    drop(conn);
    assert_eq!(definers(&pool).await, foreign, "a refused undo");
}

/// One resolution 491 settles: attaching an agent to a role counts a key's
/// columns with `array_length`. Below 491 a `public.array_length` for the
/// column's exact type answers instead, so a bound agent reads as unbound and
/// is refused (ROL03); at 491 the built-in answers and the agent is attached.
#[sqlx::test(migrations = false)]
async fn the_role_attach_counts_with_the_built_in_from_491(pool: PgPool) {
    async fn attach_bound_agent(pool: &PgPool) -> Option<String> {
        let agent = seed_plain_agent(pool).await;
        sqlx::query("INSERT INTO public.agent_capabilities (agent_id) VALUES ($1)")
            .bind(agent)
            .execute(pool)
            .await
            .expect("a row that binds the agent");
        let r = sqlx::query(
            "SELECT public.epigraph_attach_agent_to_role('role:t491', $1, NULL, NULL, 'why')",
        )
        .bind(agent)
        .execute(pool)
        .await;
        sqlstate(&r)
    }
    migrate(&pool, &below(491))
        .await
        .expect("migrate below 491");
    let node = seed_plain_agent(&pool).await;
    sqlx::query(
        "INSERT INTO public.platform_roles \
             (key, elevates, reads_audit, role_node_id, description) \
         VALUES ('role:t491', false, false, $1, 'test role')",
    )
    .bind(node)
    .execute(&pool)
    .await
    .expect("seed the role");
    // Planted before the first call: a session keeps the plans it has made.
    sqlx::raw_sql(
        "CREATE FUNCTION public.array_length(smallint[], integer) RETURNS integer \
         LANGUAGE sql IMMUTABLE AS $$ SELECT 0 $$",
    )
    .execute(&pool)
    .await
    .expect("the public overload");
    assert_eq!(
        attach_bound_agent(&pool).await.as_deref(),
        Some("ROL03"),
        "CALIBRATION: below 491 the overload answers"
    );
    migrate(&pool, &below(492)).await.expect("migrate to 491");
    assert_eq!(attach_bound_agent(&pool).await, None, "at 491");
}

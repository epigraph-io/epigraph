//! The record vocabulary under `ns/` describes what the kernel stores: its
//! namespaces are the ones the PROV-O export uses, its relations are
//! registered edges between the registered types, and its fields are real
//! columns, required exactly when the column is `NOT NULL`.
//!
//! That the three files agree with each other and accept and refuse the right
//! records is checked by `tests/ci/test_ns_vocabulary.py`.

use std::collections::{BTreeMap, BTreeSet};

use epigraph_core::relation_registry::{lookup, Endpoint};
use epigraph_engine::export::prov::{EPIGRAPH_RR_VOCAB, PROV_NAMESPACE};
use serde_json::Value;
use sqlx::PgPool;

const CONTEXT: &str = include_str!("../../../ns/rr/v0/context.jsonld");
const SCHEMA: &str = include_str!("../../../ns/rr/v0/schema.json");

/// Each kind's `entity_types.type_name`.
const ENTITY_TYPES: [(&str, &str); 7] = [
    ("Artifact", "source_artifact"),
    ("Claim", "claim"),
    ("Instrument", "agent"),
    ("Protocol", "workflow"),
    ("Request", "claim"),
    ("Run", "experiment"),
    ("Source", "paper"),
];

fn json(text: &str) -> Value {
    serde_json::from_str(text).expect("ns/ holds valid JSON")
}

/// `$defs` entries that describe a kind, with their table.
fn kinds(schema: &Value) -> BTreeMap<String, (String, Value)> {
    schema["$defs"]
        .as_object()
        .expect("$defs")
        .iter()
        .filter_map(|(name, def)| {
            let table = def["x-epigraph-table"].as_str()?;
            Some((name.clone(), (table.to_string(), def.clone())))
        })
        .collect()
}

/// The `$defs` name a property refers to, directly or through `allOf`.
fn reference(property: &Value) -> Option<&str> {
    property["$ref"]
        .as_str()
        .or_else(|| property["allOf"][0]["$ref"].as_str())
        .and_then(|r| r.strip_prefix("#/$defs/"))
}

/// The properties of a kind that are neither JSON-LD keywords nor relations.
fn columns(def: &Value) -> BTreeMap<String, Value> {
    def["properties"]
        .as_object()
        .expect("properties")
        .iter()
        .filter(|(name, p)| !name.starts_with('@') && reference(p) != Some("references"))
        .map(|(name, p)| (name.clone(), p.clone()))
        .collect()
}

/// The relations a kind is the source of.
fn relations(def: &Value) -> Vec<String> {
    def["properties"]
        .as_object()
        .expect("properties")
        .iter()
        .filter(|(_, p)| reference(p) == Some("references"))
        .map(|(name, _)| name.clone())
        .collect()
}

/// The `udt_name`s a property's values can be stored in.
fn stored_as(name: &str, property: &Value) -> &'static [&'static str] {
    if let Some(def) = reference(property) {
        return match def {
            "reference" => &["uuid"],
            "digest" => &["bytea"],
            "timestamp" => &["timestamptz"],
            "probability" => &["float8"],
            "labels" => &["_text"],
            other => panic!("{name}: no storage type for $defs/{other}"),
        };
    }
    match property["type"].as_str() {
        // A digest of any length: `source_artifacts` does not fix one.
        Some("string") if name == "content_hash" => &["bytea"],
        Some("string") => &["text", "varchar"],
        Some("integer") => &["int4"],
        Some("number") => &["float8"],
        Some("boolean") => &["bool"],
        None if property["enum"].is_array() => &["text", "varchar"],
        other => panic!("{name}: no storage type for {other:?}"),
    }
}

#[test]
fn the_context_uses_the_exports_namespaces() {
    let context = &json(CONTEXT)["@context"];
    assert_eq!(context["@vocab"], EPIGRAPH_RR_VOCAB);
    assert_eq!(context["rr"], EPIGRAPH_RR_VOCAB);
    assert_eq!(context["prov"], PROV_NAMESPACE);
}

/// Every relation the schema gives a kind is registered and may start at that
/// kind. The reverse is not asserted: a relation may be registered before the
/// vocabulary describes it.
#[test]
fn every_relation_is_registered_for_its_kind() {
    let entity: BTreeMap<_, _> = ENTITY_TYPES.into_iter().collect();
    let mut seen = BTreeSet::new();
    for (kind, (_, def)) in kinds(&json(SCHEMA)) {
        if kind == "Request" {
            continue; // a Claim with a label: `allOf` Claim, no relation of its own
        }
        for relation in relations(&def) {
            let spec = lookup(&relation).unwrap_or_else(|| panic!("{relation} is not registered"));
            assert_eq!(spec.name, relation, "not the canonical spelling");
            assert!(
                spec.domain.admits(entity[kind.as_str()]),
                "{relation} does not start at a {kind}"
            );
            seen.insert(relation);
        }
    }
    assert!(
        seen.contains("used") && seen.contains("supports"),
        "{seen:?}"
    );
}

/// The relation ends `shapes.ttl` constrains are the registry's. The shapes
/// are written against these sets, so a change to one must reach the other.
#[test]
fn the_relation_ends_the_shapes_assume_are_the_registrys() {
    let any = Endpoint::Any;
    for (relation, domain, range) in [
        (
            "associated_with",
            Endpoint::OneOf(&["activity", "experiment"]),
            Endpoint::OneOf(&["agent"]),
        ),
        (
            "based_on",
            Endpoint::OneOf(&["source_artifact"]),
            Endpoint::OneOf(&["source_artifact"]),
        ),
        (
            "generated",
            Endpoint::OneOf(&["activity", "agent", "claim", "experiment", "span"]),
            any,
        ),
        (
            "tests_hypothesis",
            Endpoint::OneOf(&["experiment"]),
            Endpoint::OneOf(&["claim"]),
        ),
        (
            "used",
            Endpoint::OneOf(&["activity", "experiment"]),
            Endpoint::OneOf(&["agent", "source_artifact"]),
        ),
        ("contradicts", any, any),
        ("corroborates", any, any),
        ("elaborates", any, any),
        ("generalizes", any, any),
        ("refutes", any, any),
        ("specializes", any, any),
        ("supports", any, any),
    ] {
        let spec = lookup(relation).expect("registered");
        assert_eq!((spec.domain, spec.range), (domain, range), "{relation}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_kind_is_stored_in_its_entity_types_table(pool: PgPool) {
    let kinds = kinds(&json(SCHEMA));
    let entity: BTreeMap<_, _> = ENTITY_TYPES.into_iter().collect();
    assert_eq!(
        kinds.keys().map(String::as_str).collect::<Vec<_>>(),
        entity.keys().copied().collect::<Vec<_>>()
    );
    for (kind, (table, _)) in &kinds {
        let registered: Option<String> =
            sqlx::query_scalar("SELECT table_name FROM public.entity_types WHERE type_name = $1")
                .bind(entity[kind.as_str()])
                .fetch_one(&pool)
                .await
                .expect("the entity type exists");
        assert_eq!(registered.as_ref(), Some(table), "{kind}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_field_is_a_column_and_is_required_when_not_null(pool: PgPool) {
    let mut wrong = Vec::new();
    for (kind, (table, def)) in kinds(&json(SCHEMA)) {
        if kind == "Request" {
            continue; // `allOf` Claim
        }
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT column_name::text, udt_name::text, is_nullable::text \
               FROM information_schema.columns \
              WHERE table_schema = 'public' AND table_name = $1",
        )
        .bind(&table)
        .fetch_all(&pool)
        .await
        .expect("read the columns");
        let stored: BTreeMap<_, _> = rows
            .into_iter()
            .map(|(name, udt, nullable)| (name, (udt, nullable == "NO")))
            .collect();
        let required: BTreeSet<&str> = def["required"]
            .as_array()
            .expect("required")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        for (name, property) in columns(&def) {
            let Some((udt, not_null)) = stored.get(&name) else {
                wrong.push(format!("{kind}.{name}: {table} has no such column"));
                continue;
            };
            if !stored_as(&name, &property).contains(&udt.as_str()) {
                wrong.push(format!("{kind}.{name}: stored as {udt}"));
            }
            if *not_null != required.contains(name.as_str()) {
                wrong.push(format!("{kind}.{name}: NOT NULL is {not_null}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A field is bounded to 0..1 exactly when its column's CHECK bounds it.
#[sqlx::test(migrations = "../../migrations")]
async fn the_bounded_fields_are_the_checked_columns(pool: PgPool) {
    let schema = json(SCHEMA);
    let bounded: Vec<String> = columns(&schema["$defs"]["Claim"])
        .into_iter()
        .filter(|(_, p)| reference(p) == Some("probability"))
        .map(|(name, _)| name)
        .collect();
    let described: Vec<String> = columns(&schema["$defs"]["Claim"]).into_keys().collect();
    let checked: Vec<String> = sqlx::query_scalar(
        "SELECT a.attname::text FROM pg_constraint c \
           JOIN pg_attribute a ON a.attrelid = c.conrelid AND c.conkey = ARRAY[a.attnum] \
          WHERE c.conrelid = 'public.claims'::regclass AND c.contype = 'c' \
            AND a.atttypid = 'float8'::regtype \
            AND pg_get_constraintdef(c.oid) LIKE '%>= (0%' \
            AND pg_get_constraintdef(c.oid) LIKE '%<= (1%' \
            AND a.attname = ANY ($1) \
          ORDER BY a.attname COLLATE \"C\"",
    )
    .bind(&described)
    .fetch_all(&pool)
    .await
    .expect("read the CHECKs");
    assert_eq!(bounded, checked);
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_run_states_are_the_tables(pool: PgPool) {
    let states: Vec<String> = json(SCHEMA)["$defs"]["Run"]["properties"]["status"]["enum"]
        .as_array()
        .expect("enum")
        .iter()
        .map(|v| v.as_str().expect("a string").to_string())
        .collect();
    let checks: Vec<String> = sqlx::query_scalar(
        "SELECT pg_get_constraintdef(c.oid) FROM pg_constraint c \
           JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey) \
          WHERE c.conrelid = 'public.experiments'::regclass \
            AND c.contype = 'c' AND a.attname = 'status'",
    )
    .fetch_all(&pool)
    .await
    .expect("read the CHECK");
    assert_eq!(checks.len(), 1, "{checks:?}");
    // The quoted literals of the definition, in order.
    let stored: Vec<String> = checks[0]
        .split('\'')
        .skip(1)
        .step_by(2)
        .map(str::to_string)
        .collect();
    assert_eq!(states, stored);
}

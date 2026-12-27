//! The record vocabulary under `ns/` describes what the kernel stores: its
//! namespaces are the ones the PROV-O export uses, its relations are
//! registered edges between the registered types, and its fields are real
//! columns, required exactly when the column is `NOT NULL` and bounded as the
//! column's CHECKs bound it.
//!
//! This file holds `schema.json` to the registry and the tables.
//! `tests/ci/test_ns_vocabulary.py` holds the context and `shapes.ttl` to
//! `schema.json`, so all three rest on the same source.

use std::collections::{BTreeMap, BTreeSet};

use epigraph_core::relation_registry::lookup;
use epigraph_engine::export::prov::{EPIGRAPH_RR_VOCAB, PROV_NAMESPACE};
use serde_json::{json, Value};
use sqlx::PgPool;

const CONTEXT: &str = include_str!("../../../ns/rr/v0/context.jsonld");
const SCHEMA: &str = include_str!("../../../ns/rr/v0/schema.json");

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

/// The `entity_types.type_name` a kind's records have as edge ends.
fn entity_type(def: &Value) -> &str {
    def["x-epigraph-entity-type"].as_str().expect("entity type")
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
    let mut seen = BTreeSet::new();
    for (kind, (_, def)) in kinds(&json(SCHEMA)) {
        if kind == "Request" {
            continue; // a Claim with a label: `allOf` Claim, no relation of its own
        }
        for relation in relations(&def) {
            let spec = lookup(&relation).unwrap_or_else(|| panic!("{relation} is not registered"));
            assert_eq!(spec.name, relation, "not the canonical spelling");
            assert!(
                spec.domain.admits(entity_type(&def)),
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

/// `x-epigraph-relations` names every relation the kinds have, with the ends
/// the registry gives it. The Python test holds the shapes to that table.
#[test]
fn the_relation_ends_are_the_registrys() {
    let schema = json(SCHEMA);
    let mut table = schema["x-epigraph-relations"]
        .as_object()
        .expect("x-epigraph-relations")
        .clone();
    table.remove("$comment");
    let described: BTreeSet<String> = kinds(&schema)
        .values()
        .flat_map(|(_, def)| relations(def))
        .collect();
    assert_eq!(table.keys().cloned().collect::<BTreeSet<_>>(), described);
    for (relation, ends) in &table {
        let spec = lookup(relation).expect("registered");
        let registered = json!({ "from": spec.domain.types(), "to": spec.range.types() });
        assert_eq!(ends, &registered, "{relation}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_kind_is_stored_in_its_entity_types_table(pool: PgPool) {
    let kinds = kinds(&json(SCHEMA));
    assert_eq!(kinds.len(), 7, "{:?}", kinds.keys());
    for (kind, (table, def)) in &kinds {
        let registered: Option<String> =
            sqlx::query_scalar("SELECT table_name FROM public.entity_types WHERE type_name = $1")
                .bind(entity_type(def))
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

/// The keywords that limit a property's values, beyond its type. References,
/// timestamps and lists are limited by their form, not by a CHECK, and the run
/// states have their own test.
fn bounds(schema: &Value, property: &Value) -> Value {
    let property = match reference(property) {
        Some("reference" | "timestamp" | "labels") => return json!({}),
        Some(def) => &schema["$defs"][def],
        None => property,
    };
    let mut keywords = property.as_object().expect("a schema").clone();
    for other in ["$comment", "type", "enum"] {
        keywords.remove(other);
    }
    Value::Object(keywords)
}

/// Every single-column CHECK on a described column, beside the bounds that say
/// the same in the schema. A field has bounds only if it is listed here.
#[sqlx::test(migrations = "../../migrations")]
async fn the_bounds_are_the_columns_checks(pool: PgPool) {
    let unit = || json!({ "minimum": 0, "maximum": 1 });
    // (field, its column's CHECK, the schema's bounds)
    let expected: [(&str, Option<&str>, Value); 8] = [
        // No CHECK: the pattern is how the column's bytes are written.
        (
            "Artifact.content_hash",
            None,
            json!({ "pattern": "^([0-9a-f]{2})*$" }),
        ),
        (
            "Claim.belief",
            Some(
                "CHECK (((belief IS NULL) OR ((belief >= (0.0)::double \
                 precision) AND (belief <= (1.0)::double precision))))",
            ),
            unit(),
        ),
        (
            "Claim.content",
            Some("CHECK ((length(TRIM(BOTH FROM content)) > 0))"),
            json!({ "pattern": "[^ ]" }),
        ),
        (
            "Claim.content_hash",
            Some("CHECK ((octet_length(content_hash) = 32))"),
            json!({ "pattern": "^[0-9a-f]{64}$" }),
        ),
        (
            "Claim.plausibility",
            Some(
                "CHECK (((plausibility IS NULL) OR ((plausibility >= \
                 (0.0)::double precision) AND (plausibility <= (1.0)::double \
                 precision))))",
            ),
            unit(),
        ),
        (
            "Claim.truth_value",
            Some(
                "CHECK (((truth_value >= (0.0)::double precision) AND \
                 (truth_value <= (1.0)::double precision)))",
            ),
            unit(),
        ),
        (
            "Instrument.display_name",
            Some(
                "CHECK (((display_name IS NULL) OR (length(TRIM(BOTH FROM \
                 display_name)) > 0)))",
            ),
            json!({ "pattern": "[^ ]" }),
        ),
        (
            "Source.licence",
            Some(
                "CHECK (((licence IS NULL) OR ((licence <> ''::text) AND \
                 (licence = btrim(licence)))))",
            ),
            json!({ "pattern": r"^[^ ]([\s\S]*[^ ])?$" }),
        ),
    ];

    let schema = json(SCHEMA);
    let mut bounded = BTreeMap::new();
    let mut checked: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (kind, (table, def)) in kinds(&schema) {
        if kind == "Request" {
            continue; // `allOf` Claim
        }
        let described = columns(&def);
        for (name, property) in &described {
            let bounds = bounds(&schema, property);
            if bounds != json!({}) {
                bounded.insert(format!("{kind}.{name}"), bounds);
            }
        }
        let checks: Vec<(String, String)> = sqlx::query_as(
            "SELECT a.attname::text, pg_get_constraintdef(c.oid) \
               FROM pg_constraint c \
               JOIN pg_attribute a ON a.attrelid = c.conrelid AND c.conkey = ARRAY[a.attnum] \
              WHERE c.conrelid = ('public.' || $1)::regclass AND c.contype = 'c' \
                AND a.attname = ANY ($2) AND (a.attname, $1) <> ('status', 'experiments') \
              ORDER BY 1, 2",
        )
        .bind(&table)
        .bind(described.into_keys().collect::<Vec<_>>())
        .fetch_all(&pool)
        .await
        .expect("read the CHECKs");
        for (name, check) in checks {
            checked
                .entry(format!("{kind}.{name}"))
                .or_default()
                .push(check);
        }
    }
    let expected_checks: BTreeMap<String, Vec<String>> = expected
        .iter()
        .filter_map(|(field, check, _)| Some(((*field).to_string(), vec![(*check)?.to_string()])))
        .collect();
    assert_eq!(checked, expected_checks);
    let expected_bounds: BTreeMap<String, Value> = expected
        .into_iter()
        .map(|(field, _, bounds)| (field.to_string(), bounds))
        .collect();
    assert_eq!(bounded, expected_bounds);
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

//! Every free-form JSON parameter must declare a concrete JSON Schema `type`.
//!
//! Backlog BL-1: `submit_ds_evidence`'s `masses` parameter had no declared
//! `type` in the generated `inputSchema`. schemars 1 renders a bare
//! `serde_json::Value` field as the *permissive* schema (the JSON literal
//! `true`, which a `description` attribute then widens to a lone
//! `{"description": "..."}` object) — no type information at all. Clients that
//! build their argument payload from the advertised schema have nothing to tell
//! them the value is an object, serialise it as a string, and the server
//! rejects the call before any work happens. The tool is effectively
//! uncallable.
//!
//! This test asserts against `EpiGraphMcpFull::all_tools_json()` — the same
//! router-derived schema that `tools/list` hands the client — rather than
//! re-deriving with `schema_for!`, so it fails if the wire contract regresses
//! even when the type definitions still look right.

use epigraph_mcp::EpiGraphMcpFull;

/// Locate a tool's declared subschema for one named parameter.
fn property_schema(tools: &serde_json::Value, tool: &str, field: &str) -> serde_json::Value {
    let entry = tools
        .as_array()
        .expect("all_tools_json must return an array")
        .iter()
        .find(|t| t.get("name").and_then(serde_json::Value::as_str) == Some(tool))
        .unwrap_or_else(|| panic!("tool `{tool}` is not registered on the router"));

    entry
        .get("inputSchema")
        .and_then(|s| s.get("properties"))
        .and_then(|p| p.get(field))
        .unwrap_or_else(|| {
            panic!(
                "tool `{tool}` declares no `{field}` property; inputSchema = {}",
                entry.get("inputSchema").unwrap_or(&serde_json::Value::Null)
            )
        })
        .clone()
}

/// True when `schema` declares `type` equal to `expected`, either directly
/// (`"type": "object"`) or as one member of a union (`"type": ["object",
/// "null"]`, which is how schemars renders an `Option<T>`).
fn declares_type(schema: &serde_json::Value, expected: &str) -> bool {
    match schema.get("type") {
        Some(serde_json::Value::String(s)) => s == expected,
        Some(serde_json::Value::Array(v)) => v.iter().any(|t| t.as_str() == Some(expected)),
        _ => false,
    }
}

fn assert_declares(tools: &serde_json::Value, tool: &str, field: &str, expected: &str) {
    let schema = property_schema(tools, tool, field);

    // The regression being guarded is a schema of the JSON literal `true` (or
    // `{}`): syntactically valid, semantically "anything goes", and useless to
    // a client that has to decide how to serialise the argument.
    assert!(
        schema.is_object(),
        "`{tool}.{field}` schema is the permissive literal `{schema}`, not an object — \
         a client has no way to know it must send a JSON {expected}"
    );
    assert!(
        declares_type(&schema, expected),
        "`{tool}.{field}` must declare \"type\": \"{expected}\" (bare or in a union with \
         \"null\"); got {schema}"
    );
    // Pinning the type must not cost the prose that tells an agent what to put
    // in the field — schemars merges `with` and `description`, and a future
    // bump that stops merging them would silently strip every one of these.
    assert!(
        schema
            .get("description")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|d| !d.is_empty()),
        "`{tool}.{field}` lost its description when the type was pinned; got {schema}"
    );
    println!("{tool}.{field} => {schema}");
}

#[test]
fn free_form_json_params_declare_a_concrete_type() {
    let tools = EpiGraphMcpFull::all_tools_json();

    // Required (non-Option) object parameters.
    assert_declares(&tools, "submit_ds_evidence", "masses", "object");
    assert_declares(&tools, "publish_event", "payload", "object");

    // Optional object parameters — the `Option` wrapper must survive, so these
    // are additionally allowed (and expected) to admit "null".
    assert_declares(&tools, "link_hierarchical", "properties", "object");
    assert_declares(&tools, "link_epistemic", "properties", "object");
    assert_declares(&tools, "patch_claim", "properties", "object");
}

/// The three optional parameters must stay optional. Declaring a type is only
/// a fix if it does not silently promote the field to required — that would
/// break every existing caller that omits it.
#[test]
fn optional_object_params_stay_optional() {
    let tools = EpiGraphMcpFull::all_tools_json();

    for (tool, field) in [
        ("link_hierarchical", "properties"),
        ("link_epistemic", "properties"),
        ("patch_claim", "properties"),
    ] {
        let entry = tools
            .as_array()
            .expect("array")
            .iter()
            .find(|t| t.get("name").and_then(serde_json::Value::as_str) == Some(tool))
            .unwrap_or_else(|| panic!("tool `{tool}` is not registered"));

        let required = entry
            .get("inputSchema")
            .and_then(|s| s.get("required"))
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();

        assert!(
            !required.iter().any(|r| r.as_str() == Some(field)),
            "`{tool}.{field}` is Option<_> and must not appear in `required`; required = {required:?}"
        );

        // Absent from `required` is only half of "optional": the value must
        // also still be allowed to *be* null. rmcp renders that as
        // `"nullable": true`; a schemars/rmcp bump could switch to the
        // `"type": ["object","null"]` union instead. Either is fine — silently
        // losing both is not, and `required` alone would not catch it.
        let schema = property_schema(&tools, tool, field);
        assert!(
            schema.get("nullable") == Some(&serde_json::Value::Bool(true))
                || declares_type(&schema, "null"),
            "`{tool}.{field}` is Option<_> but its schema no longer admits null \
             (neither `nullable: true` nor a \"null\" type member); got {schema}"
        );
    }
}

/// `masses` values must be advertised as plain numbers. Typing them as `f64`
/// would also emit `"format": "double"`, and a certain mass of 1.0 arrives as
/// the JSON integer `1` from any client whose encoder drops the trailing
/// `.0` — which the handler accepts (serde coerces int to f64) but a
/// format-asserting client validator could reject. That would re-introduce a
/// narrower copy of the very "tool is uncallable" bug BL-1 describes.
#[test]
fn ds_mass_values_are_plain_numbers_not_format_constrained() {
    let tools = EpiGraphMcpFull::all_tools_json();
    let schema = property_schema(&tools, "submit_ds_evidence", "masses");

    let values = schema
        .get("additionalProperties")
        .unwrap_or_else(|| panic!("masses must constrain its values; got {schema}"));

    assert!(
        declares_type(values, "number"),
        "masses values must declare \"type\": \"number\"; got {values}"
    );
    assert!(
        values.get("format").is_none(),
        "masses values must not carry a `format` assertion — the integer `1` is a \
         legal certain mass and the handler accepts it; got {values}"
    );
}

/// Follow `schema` through a local `$ref` (into the input schema's `$defs`)
/// and an `Option`'s `anyOf: [T, {"type": "null"}]` to the non-null subschema.
fn resolve_non_null(
    input_schema: &serde_json::Value,
    schema: &serde_json::Value,
) -> serde_json::Value {
    let mut s = schema.clone();
    for _ in 0..8 {
        if let Some(r) = s.get("$ref").and_then(serde_json::Value::as_str) {
            let name = r.rsplit('/').next().unwrap_or_default();
            s = input_schema
                .get("$defs")
                .or_else(|| input_schema.get("definitions"))
                .and_then(|d| d.get(name))
                .unwrap_or_else(|| panic!("unresolved $ref {r} in {input_schema}"))
                .clone();
            continue;
        }
        if let Some(arms) = s.get("anyOf").and_then(serde_json::Value::as_array) {
            let non_null: Vec<&serde_json::Value> = arms
                .iter()
                .filter(|a| a.get("type").and_then(serde_json::Value::as_str) != Some("null"))
                .collect();
            if non_null.len() == 1 {
                s = non_null[0].clone();
                continue;
            }
        }
        break;
    }
    s
}

/// Backlog 5179afe6: `currency` is one parameter across the `query_claims*`
/// family, so both tools must advertise it identically, as the flat string
/// enum a client can build a picker from, not a per-variant `oneOf` (what
/// schemars renders for a unit-variant enum whose variants carry doc
/// comments).
#[test]
fn currency_is_a_flat_string_enum_on_every_query_claims_tool() {
    let tools = EpiGraphMcpFull::all_tools_json();
    for tool in ["query_claims", "query_claims_by_label"] {
        let input_schema = tools
            .as_array()
            .expect("all_tools_json must return an array")
            .iter()
            .find(|t| t.get("name").and_then(serde_json::Value::as_str) == Some(tool))
            .and_then(|t| t.get("inputSchema"))
            .unwrap_or_else(|| panic!("tool `{tool}` has no inputSchema"))
            .clone();
        let field = property_schema(&tools, tool, "currency");
        let resolved = resolve_non_null(&input_schema, &field);
        assert_eq!(
            resolved.get("type").and_then(serde_json::Value::as_str),
            Some("string"),
            "`{tool}.currency` must resolve to a plain string schema; got {resolved}"
        );
        assert_eq!(
            resolved.get("enum"),
            Some(&serde_json::json!(["current", "superseded", "all"])),
            "`{tool}.currency` must advertise exactly current | superseded | all as a flat \
             enum; got {resolved}"
        );
        assert!(
            field
                .get("description")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|d| d.contains("\"current\"")),
            "`{tool}.currency` must keep its description naming the default; got {field}"
        );
    }
}

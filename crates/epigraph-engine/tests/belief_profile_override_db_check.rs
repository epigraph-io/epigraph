//! Belief profile overrides: the DATABASE refuses an object the read path
//! would ignore (migration 401, backlog 8773a687).
//!
//! Before 401 only `set_frame_overrides` checked an override; a raw SQL write
//! to `frames.properties` or `perspectives.properties` stored anything, and
//! an invalid object stayed silently inert at every read. Asserted here:
//!
//! - the shape 401 checks against is the served profile's, field by field
//!   (a field added to or removed from `BeliefProfile` fails this test until
//!   the SQL shape follows);
//! - over a corpus built from every parameter (good and bad values of each
//!   kind, at every path), the SQL check refuses everything
//!   `validate_overrides` refuses, and accepts everything it accepts except
//!   the one documented stricter corner;
//! - raw SQL inserts and updates of `frames` and `perspectives` carrying a
//!   refused object fail `23514` and change nothing; a valid object, its
//!   removal and an unrelated key still write; a row holding a refused
//!   object from before 401 can still have its other keys written.

use epigraph_db::{FrameRepository, PerspectiveRepository};
use epigraph_engine::belief_profile::{validate_overrides, BeliefProfile, PROFILE_PROPERTY_KEY};
use serde_json::{json, Map, Value};
use sqlx::PgPool;
use uuid::Uuid;

async fn sql_problem(pool: &PgPool, overrides: &Value) -> Option<String> {
    sqlx::query_scalar("SELECT public.epigraph_belief_profile_override_problem($1)")
        .bind(overrides)
        .fetch_one(pool)
        .await
        .expect("call the 401 check")
}

async fn sql_shape(pool: &PgPool) -> Value {
    sqlx::query_scalar("SELECT public.epigraph_belief_profile_shape()")
        .fetch_one(pool)
        .await
        .expect("read the 401 shape")
}

fn kind(shape: &Value) -> &str {
    match shape {
        Value::String(s) => s.as_str(),
        Value::Object(m) => m.keys().next().map(String::as_str).unwrap_or("?"),
        _ => "?",
    }
}

/// The served value at `path` conforms to `shape`, and every struct node
/// names exactly the fields the served profile serializes.
fn assert_shape_matches(shape: &Value, value: &Value, path: &str) {
    match kind(shape) {
        "struct" => {
            let fields = shape["struct"].as_object().expect("struct fields");
            let obj = value
                .as_object()
                .unwrap_or_else(|| panic!("`{path}` is a struct in SQL, not in the profile"));
            let sql: Vec<&String> = fields.keys().collect();
            let rust: Vec<&String> = obj.keys().collect();
            let mut sql_sorted = sql.clone();
            sql_sorted.sort();
            let mut rust_sorted = rust.clone();
            rust_sorted.sort();
            assert_eq!(
                sql_sorted, rust_sorted,
                "`{path}`: migration 401's shape and BeliefProfile name different fields; \
                 update epigraph_belief_profile_shape() in a new migration"
            );
            for (k, s) in fields {
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                assert_shape_matches(s, &obj[k], &p);
            }
        }
        "map" => {
            let obj = value
                .as_object()
                .unwrap_or_else(|| panic!("`{path}` is a map in SQL, not in the profile"));
            for (k, v) in obj {
                assert_shape_matches(&shape["map"], v, &format!("{path}.{k}"));
            }
        }
        "list" => {
            for v in value.as_array().unwrap_or_else(|| panic!("`{path}` list")) {
                assert_shape_matches(&shape["list"], v, path);
            }
        }
        "enum" => assert!(
            shape["enum"].as_array().unwrap().contains(&value.clone()),
            "`{path}` = {value} is not one of the SQL variants {}",
            shape["enum"]
        ),
        "tagged" => match value {
            Value::String(_) => assert!(
                shape["tagged"]["unit"].as_array().unwrap().contains(value),
                "`{path}` = {value} is not a SQL unit variant"
            ),
            Value::Object(m) => {
                assert_eq!(m.len(), 1, "`{path}` = {value}");
                let (k, v) = m.iter().next().unwrap();
                let node = shape["tagged"]["newtype"]
                    .get(k)
                    .unwrap_or_else(|| panic!("`{path}`: variant `{k}` missing in SQL"));
                assert_shape_matches(node, v, &format!("{path}.{k}"));
            }
            _ => panic!("`{path}` = {value}: not an enum value"),
        },
        "triple" => assert_eq!(
            value.as_array().map(Vec::len),
            Some(3),
            "`{path}` = {value}"
        ),
        "string" => assert!(value.is_string(), "`{path}` = {value}"),
        "unit" | "weight" => assert!(value.is_number(), "`{path}` = {value}"),
        "days" => assert!(value.is_u64(), "`{path}` = {value}"),
        other => panic!("`{path}`: unknown SQL node kind {other}"),
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_sql_shape_is_the_served_profile_field_by_field(pool: PgPool) {
    let shape = sql_shape(&pool).await;
    let served = serde_json::to_value(BeliefProfile::served()).expect("serialize");
    assert_shape_matches(&shape, &served, "");

    // The whole served profile, minus `lens`, is itself a valid override:
    // both checks accept it.
    let mut whole = served.as_object().unwrap().clone();
    whole.remove("lens");
    let whole = Value::Object(whole);
    validate_overrides(&whole).expect("the served profile as an override");
    assert_eq!(sql_problem(&pool, &whole).await, None);
}

/// Good and bad values of a node's kind.
fn candidates(shape: &Value) -> Vec<Value> {
    let mut out = vec![
        Value::Null,
        json!("x"),
        json!(true),
        json!([]),
        json!({}),
        json!(0.5),
        json!(-0.1),
        json!(1.5),
    ];
    match kind(shape) {
        "unit" => out.extend([json!(0), json!(1), json!(1.0), json!(0.0)]),
        "weight" => out.extend([json!(0), json!(5), json!(1e300), json!(-1)]),
        "days" => out.extend([
            json!(0),
            json!(30),
            json!(30.0),
            json!(-1),
            json!(4_294_967_295_u64),
            json!(4_294_967_296_u64),
        ]),
        "string" => out.extend([json!(""), json!(1)]),
        "triple" => out.extend([
            json!([0.1, 0.2, 0.7]),
            json!([0, 0, 1]),
            json!([0.1, 0.2]),
            json!([0.1, 0.2, 0.3, 0.4]),
            json!([1.5, 0.0, 0.0]),
            json!([null, 0.0, 0.0]),
            json!(["a", 0.0, 0.0]),
        ]),
        "map" => {
            for elem in candidates(&shape["map"]) {
                out.push(json!({ "probe": elem }));
            }
            out.push(json!({ "probe": null, "other": null }));
        }
        "struct" => out.extend([
            json!({ "zz_unknown": 0.5 }),
            json!({ "zz_unknown": null }),
            json!({ "zz_unknown": {} }),
        ]),
        "enum" => {
            out.extend(shape["enum"].as_array().unwrap().iter().cloned());
            out.extend([json!("bogus"), json!("Class"), json!(1)]);
        }
        "list" => {
            for elem in candidates(&shape["list"]) {
                out.push(json!([elem]));
            }
            out.push(json!(["explicit", "model", "explicit"]));
        }
        "tagged" => {
            out.extend(shape["tagged"]["unit"].as_array().unwrap().iter().cloned());
            out.extend([
                json!("weight"),
                json!({ "weight": 0.2 }),
                json!({ "weight": 1 }),
                json!({ "weight": 1.5 }),
                json!({ "weight": "x" }),
                json!({ "weight": null }),
                json!({ "weight": 0.2, "zz": null }),
                json!({ "weight": 0.2, "zz": 1 }),
                json!({ "bogus": 0.2 }),
                json!({ "suppress": null }),
            ]);
        }
        _ => {}
    }
    out
}

/// Every (path, value) probe: the value placed at every node of the shape,
/// wrapped in the objects of its parents.
fn probes(shape: &Value, path: &[String], out: &mut Vec<(String, Value)>) {
    for v in candidates(shape) {
        let mut wrapped = v;
        for k in path.iter().rev() {
            let mut m = Map::new();
            m.insert(k.clone(), wrapped);
            wrapped = Value::Object(m);
        }
        out.push((path.join("."), wrapped));
    }
    if kind(shape) == "struct" {
        for (k, s) in shape["struct"].as_object().unwrap() {
            if path.is_empty() && k == "lens" {
                continue;
            }
            let mut p = path.to_vec();
            p.push(k.clone());
            probes(s, &p, out);
        }
    }
}

/// The one corner where SQL is stricter than Rust (migration 401, section
/// 2 (b)): `testimonial_when_evidenced` as an object without its own
/// `weight`, which Rust accepts only over a served `{"weight": w}`.
fn strict_corner(path: &str, override_value: &Value) -> bool {
    if path != "testimonial_when_evidenced" {
        return false;
    }
    let v = &override_value["testimonial_when_evidenced"];
    v.is_object() && v.get("weight").is_none_or(Value::is_null)
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_sql_check_refuses_everything_the_read_path_would_ignore(pool: PgPool) {
    let shape = sql_shape(&pool).await;
    let mut corpus = Vec::new();
    probes(&shape, &[], &mut corpus);
    // The top level's own cases.
    for v in [
        json!({ "lens": {} }),
        json!({ "lens": null }),
        json!({ "zz_unknown": null }),
        json!({ "zz_unknown": 1 }),
        json!({ "testimonial_ceiling": 0.2, "forecast": { "model_weight": 7.0 } }),
    ] {
        corpus.push((String::new(), v));
    }
    assert!(corpus.len() > 500, "the corpus covers every parameter");

    let (mut accepted, mut refused) = (0, 0);
    for (path, v) in &corpus {
        let rust_ok = validate_overrides(v).is_ok();
        let sql = sql_problem(&pool, v).await;
        if rust_ok {
            accepted += 1;
            assert!(
                sql.is_none() || strict_corner(path, v),
                "`{path}`: the read path applies {v} but the database refuses it: {sql:?}"
            );
        } else {
            refused += 1;
            assert!(
                sql.is_some(),
                "`{path}`: the read path IGNORES {v} but the database would store it"
            );
        }
    }
    assert!(accepted > 50 && refused > 300, "{accepted} / {refused}");
}

async fn frame(pool: &PgPool) -> Uuid {
    FrameRepository::create(
        pool,
        &format!("401 frame {}", Uuid::new_v4()),
        None,
        &["H0".to_string(), "H1".to_string()],
    )
    .await
    .expect("frame")
    .id
}

async fn perspective(pool: &PgPool) -> Uuid {
    PerspectiveRepository::create(
        pool,
        &format!("401 lens {}", Uuid::new_v4()),
        None,
        None,
        Some("analytical"),
        &[],
        None,
        None,
    )
    .await
    .expect("perspective")
    .id
}

async fn properties(pool: &PgPool, table: &str, id: Uuid) -> Value {
    sqlx::query_scalar(&format!("SELECT properties FROM {table} WHERE id = $1"))
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read properties")
}

fn sqlstate(r: Result<sqlx::postgres::PgQueryResult, sqlx::Error>, what: &str) -> String {
    match r {
        Ok(_) => panic!("{what}: the database stored it"),
        Err(e) => e
            .as_database_error()
            .unwrap_or_else(|| panic!("{what}: not a database error: {e:?}"))
            .code()
            .map(|c| c.to_string())
            .unwrap_or_default(),
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn raw_sql_cannot_store_a_refused_object_on_frames_or_perspectives(pool: PgPool) {
    let bad = json!({ "testimonial_ceiling": 1.5 });
    let good = json!({ "testimonial_ceiling": 0.2 });
    assert!(validate_overrides(&bad).is_err() && validate_overrides(&good).is_ok());

    // INSERT.
    let ins = sqlx::query(
        "INSERT INTO frames (name, hypotheses, properties) \
         VALUES ($1, ARRAY['h0','h1'], jsonb_build_object('belief_profile', $2::jsonb))",
    )
    .bind(format!("401 bad {}", Uuid::new_v4()))
    .bind(&bad)
    .execute(&pool)
    .await;
    assert_eq!(sqlstate(ins, "frames insert"), "23514");

    for table in ["frames", "perspectives"] {
        let id = if table == "frames" {
            frame(&pool).await
        } else {
            perspective(&pool).await
        };
        let set = format!(
            "UPDATE {table} SET properties = properties || \
             jsonb_build_object('belief_profile', $2::jsonb) WHERE id = $1"
        );
        let before = properties(&pool, table, id).await;
        let r = sqlx::query(&set).bind(id).bind(&bad).execute(&pool).await;
        assert_eq!(sqlstate(r, table), "23514", "{table}: refused");
        assert_eq!(
            properties(&pool, table, id).await,
            before,
            "{table}: unchanged"
        );

        // A valid object writes, and so does its removal.
        sqlx::query(&set)
            .bind(id)
            .bind(&good)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("{table}: a valid object writes: {e}"));
        assert_eq!(
            properties(&pool, table, id).await[PROFILE_PROPERTY_KEY],
            good
        );
        let r = sqlx::query(&set)
            .bind(id)
            .bind(json!({ "lens": {} }))
            .execute(&pool)
            .await;
        assert_eq!(sqlstate(r, table), "23514", "{table}: lens refused");
        sqlx::query(&format!(
            "UPDATE {table} SET properties = properties - 'belief_profile' WHERE id = $1"
        ))
        .bind(id)
        .execute(&pool)
        .await
        .unwrap_or_else(|e| panic!("{table}: removal writes: {e}"));
        assert!(properties(&pool, table, id)
            .await
            .get(PROFILE_PROPERTY_KEY)
            .is_none());
    }

    let ins = sqlx::query(
        "INSERT INTO perspectives (name, properties) \
         VALUES ($1, jsonb_build_object('belief_profile', $2::jsonb))",
    )
    .bind(format!("401 bad lens {}", Uuid::new_v4()))
    .bind(json!(0.5))
    .execute(&pool)
    .await;
    assert_eq!(sqlstate(ins, "perspectives insert"), "23514");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_row_holding_a_refused_object_from_before_401_keeps_its_other_keys_writable(
    pool: PgPool,
) {
    let f = frame(&pool).await;
    // A row written before 401 existed: the guard is off for the seed.
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("ALTER TABLE frames DISABLE TRIGGER frames_belief_profile_override_guard")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE frames SET properties = properties || \
         '{\"belief_profile\": {\"testimonial_cieling\": 0.2}}'::jsonb WHERE id = $1",
    )
    .bind(f)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("ALTER TABLE frames ENABLE TRIGGER frames_belief_profile_override_guard")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // Another key of the row still writes.
    sqlx::query(
        "UPDATE frames SET properties = properties || '{\"note\": \"kept\"}'::jsonb WHERE id = $1",
    )
    .bind(f)
    .execute(&pool)
    .await
    .expect("an unrelated key writes on a legacy row");
    // The object itself is replaced only by a valid one.
    let r = sqlx::query(
        "UPDATE frames SET properties = properties || \
         '{\"belief_profile\": {\"testimonial_ceiling\": 2}}'::jsonb WHERE id = $1",
    )
    .bind(f)
    .execute(&pool)
    .await;
    assert_eq!(sqlstate(r, "a second refused object"), "23514");
    sqlx::query(
        "UPDATE frames SET properties = properties || \
         '{\"belief_profile\": {\"testimonial_ceiling\": 0.2}}'::jsonb WHERE id = $1",
    )
    .bind(f)
    .execute(&pool)
    .await
    .expect("a valid object replaces it");
}

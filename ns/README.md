# EpiGraph's record vocabulary

**Status:** v0, hand-written. The addresses below are not registered yet, so
they do not resolve; use the files from this directory.

| File | What it is |
|---|---|
| [`rr/v0/context.jsonld`](rr/v0/context.jsonld) | JSON-LD 1.1 context: every key, its IRI and its type |
| [`rr/v0/schema.json`](rr/v0/schema.json) | JSON Schema (2020-12) of one record in compact form |
| [`rr/v0/shapes.ttl`](rr/v0/shapes.ttl) | SHACL shapes: the same fields, plus the ends of the relations |
| [`w3id/htaccess.draft`](w3id/htaccess.draft) | Draft redirects for the w3id.org registration |

The terms live in `https://w3id.org/epigraph/ns/rr#`, the namespace the
PROV-O export already uses (`EPIGRAPH_RR_VOCAB` in
`crates/epigraph-engine/src/export/prov.rs`). The namespace carries no version;
the files do.

## Kinds

| Class | Stored in | Notes |
|---|---|---|
| `Claim` | `claims` | the only kind that carries belief |
| `Request` | `claims` | a claim labelled `request`, typed `["Claim", "Request"]` |
| `Run` | `experiments` | |
| `Protocol` | `workflows` | one generation of a workflow |
| `Artifact` | `source_artifacts` | identity only, never bytes |
| `Source` | `papers` | |
| `Instrument` | `agents` | an agent labelled `instrument` |

Question, Observation and Research Bundle are planned kinds with no table yet,
so v0 does not describe them.

## Rules

- **A field is a column.** Each property has the name of the column it holds.
  It is required exactly when the column is `NOT NULL`, and absent when the
  column is `NULL`. Bounds and value lists are the table's own
  `CHECK`s, so `pignistic_prob`, whose column has none, is unbounded here.
- **A relation is a registered edge.** It points from the edge's source to its
  target, as `crates/epigraph-core/src/relation_registry.rs` defines it. So
  `generated` runs from the run to what it generated, the reverse of
  `prov:wasGeneratedBy`; the PROV-O mapping stays in the export.
- **Only claims carry belief.** The belief fields are refused on every other
  kind, including `Protocol`, whose table has a `truth_value` column.
- **Records are open.** A property these files do not describe is not an error.
- **Ids are IRIs.** The prefixes `claim:`, `agent:` and so on belong to the
  issuing instance (`<base>/r/<kind>/`), so this context does not declare them.
  A document using them declares them itself, after this context.

Left out on purpose: columns that only the database uses (embeddings, scan
times), key material, free-form `properties` and `metadata`, a run's free-text
protocol and method list, and the owning group and visibility.

## Checks

- `tests/ci/test_ns_vocabulary.py`: the three files agree with each other, and
  accepted and refused sample records behave as described.
- `crates/epigraph-engine/tests/ns_vocabulary.rs`: the namespaces, relations,
  columns, required fields and run states match the code and the schema.

A migration that changes one of these columns changes these files with it.
These files will later be generated from the relation registry.

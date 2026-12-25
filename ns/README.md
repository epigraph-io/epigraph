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

## What v0 leaves out

Every table also has an `id` (it is in the record's IRI) and most have an
owning group, a visibility and free-form `properties` or `metadata`. None of
these are described, nor are:

| Class | Columns not described |
|---|---|
| `Claim`, `Request` | candidate state and its decision, retirement, classification, signature and signer, the mass and beta columns behind the belief fields, the belief frame, trace, theme and step lineage, and the embedding, search and scan columns |
| `Run` | the free-text protocol, its source and the method list |
| `Protocol` | `truth_value`, and the goal's embedding and its opt-out |
| `Source` | the abstract and the source digest |
| `Instrument` | agent type, role, state, ORCID, ROR id, parent agent, public key and key kind, limits, and the profile, default-group and name-scope settings |

So a `Claim` record does not say whether the claim is still a candidate, nor
why it stopped being current. Whoever writes the records decides which claims
to include.

Three registered relations are not described: `CORROBORATED`,
`frame_validates` and `informs`. `generated` is described on a `Run` only; the
registry also lets a claim, an agent, an activity or a span generate something.

## Validating a record

Use both files. Each accepts records the other refuses:

- **`schema.json` alone** does not see a relation from or to the wrong kind, a
  `belief` above `plausibility`, a belief field written as `rr:truth_value` or
  as a full IRI on another kind, or an impossible date such as month 13.
- **`shapes.ttl` alone** sees only triples, and only on records of a class it
  knows. It does not see a missing or misspelt `@type`, a missing `labels`, a
  `null`, text that is not an IRI where one belongs (it becomes a relative
  IRI), or a number written as a string.

The schema is for documents written in this compact form. Expanding and
compacting a document keeps it valid, but rebuilding one from RDF triples need
not: an empty `labels` leaves no triple, though the schema requires the key,
and a processor may return a typed number as a string. That affects `Claim`,
`Request` and `Protocol`. Validate such data with the shapes.

## Checks

- `crates/epigraph-engine/tests/ns_vocabulary.rs` holds `schema.json` to the
  code and the migrated tables: namespaces, columns, required fields, bounds,
  run states, and the ends of each relation (`x-epigraph-relations`).
- `tests/ci/test_ns_vocabulary.py` holds the context and the shapes to
  `schema.json`, field by field and relation by relation, and checks that
  sample records are accepted and refused as described here.

A migration that changes one of these columns changes these files with it.
These files will later be generated from the relation registry.

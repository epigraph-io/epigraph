# Embedding spaces: a per-space vector store

**Status:** Option (a) is adopted (backlog a5589fe9) and partly built.

- Built: the registry, the store and its guards (migration 420); the retirement and seal deletes;
  the local provider and its per-space backfill, `embed_backfill --space` (backlog a05fa2ba, see
  "Running a local space").
- Not built: readers that name a space, online writes into a local space, the outbox `space_id`,
  the per-space audits, and the copy of today's columns. Until readers name their space, vectors
  in a local space are stored but searched by nothing.

The "Today" section describes the columns every reader still uses.

## Why

Every vector EpiGraph stores today comes from an external API. A deployment that must not send
claim text, evidence text or recall queries to a third party (local-only groups, backlog 3980fd41)
needs a model running on its own hardware. A local model embeds into a DIFFERENT vector space from
`text-embedding-3-small`, and cosine similarity between two spaces means nothing. So the question
this note answers is where a second space's vectors live, and how every reader and writer knows
which space it is using.

Two options were considered:

- **(a) A per-space store**: one row per (claim, space), and a registry of spaces. Several spaces
  coexist; each reader names the space it searches.
- **(b) One owning space, moved**: re-embed the whole corpus with the local model and make it the
  single owner of `claims.embedding`.

This note chooses **(a)**. Option (b) makes every deployment pay for a full re-embed, gives up the
OpenAI space for deployments that are content with it, and leaves a third space (a later model) to
the same problem. Option (a) makes the space explicit once, and a later model is one registry row.

## Today

Vector columns in the schema:

| Table | Column | Dimension | Written by | Read by |
|---|---|---|---|---|
| `claims` | `embedding` | 1536 (`text-embedding-3-small`) | every online write path, the outbox drain (375), `embed_backfill` | online recall and search, themes, cross-source matching |
| `claims` | `embedding_3072` (027) | 3072 (`text-embedding-3-large`) | `epigraph-cli reembed` only | offline reads only (CLAUDE.md: "`embedding_3072` is offline-only") |
| `evidence` | `embedding` (001), `embedding_3072` (027) | 1536, 3072 | evidence writers, `reembed` | evidence search |
| `claim_themes`, `cluster_centroids` | `centroid`, `centroid_3072` (027) | 1536, 3072 | theme and cluster jobs | theme leg of recall, diverse retrieval |
| `workflows` | `goal_embedding` (040) | 1536 | workflow write paths, `embed_backfill` | `find_workflow` and the hierarchical workflow searches |
| `behavioral_executions` | `goal_embedding` (002) | 1536 | execution recording | execution similarity |
| `entities`, `methods`, `experiment_entities`, `harvester_enriched_concepts` | `embedding` (001) | 1536 | their own writers | their own searches |

`cluster_centroids.umap_centroid` (222, 32 dimensions) is a projection of the 1536 space, not a
space of its own.

The rules a new store has to keep:

- **Column owner** (`crates/epigraph-api/src/embedding_restore.rs`,
  `EmbeddingProviderKind::may_restore_claim_embeddings`): only the OpenAI provider may write
  `claims.embedding`. Jina works, but it embeds into a different space, and one ANN column holding
  two spaces degrades recall with no error.
- **Null both on retirement** (CLAUDE.md, "Cleanup paths"): `chk_deprecated_no_embedding` (052,
  widened to `embedding_3072` by 144) refuses a non-current claim that carries a vector, per
  statement.
- **No vector on a sealed row** (212): a row trigger refuses any vector write onto a claim or
  evidence row whose content is sealed.
- **Online recall is pinned to 1536** (`epigraph_engine::recall::ONLINE_RECALL_DIM`): online recall
  and search refuse every other dimension, because `embedding_3072` has no online writer.
- **The outbox** (375): a claim that commits without a vector enqueues one `embedding_generation`
  job, whose payload is `{"EmbeddingGeneration": {"claim_id": …}}`
  (`epigraph-jobs`, `embedding_generation_payload_shape_is_pinned`).
- **Audits** (CLAUDE.md, "Auditing the gap"): `live_missing`, `stale_present` and
  `sealed_with_embedding` read `claims.embedding` and `claims.embedding_3072` by name.

Providers in `crates/epigraph-embeddings/src/providers/`: `openai.rs`, `jina.rs`, `mock.rs` and
`loopback.rs` (the local model). The MCP server's `McpEmbedder` (`crates/epigraph-mcp/src/embed.rs`)
generates through `OpenAiProvider` and implements `EmbeddingService` (backlog ef32cdeb), so no
write path bypasses that trait.

## The design

### The registry

```sql
CREATE TABLE embedding_spaces (
    id            uuid PRIMARY KEY,
    name          text NOT NULL UNIQUE,      -- e.g. 'openai-3-small-1536'
    provider      text NOT NULL,             -- 'openai' | 'jina' | 'local'
    model         text NOT NULL,             -- the provider's model name
    dimension     integer NOT NULL CHECK (dimension > 0),
    weights_hash  text,                      -- required for a local model, NULL for an API model
    created_at    timestamptz NOT NULL DEFAULT now(),
    retired_at    timestamptz
);
```

A space is immutable once it holds a vector: a new model, a new dimension or new weights is a new
row. `weights_hash` is what makes a local space reproducible: the provider refuses to start when
the weights it loaded do not hash to the value of the space it is configured for.

### The store

```sql
CREATE TABLE claim_embeddings (
    claim_id    uuid NOT NULL REFERENCES claims(id) ON DELETE CASCADE,
    space_id    uuid NOT NULL REFERENCES embedding_spaces(id),
    vector      vector NOT NULL,             -- untyped: the dimension is the space's
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (claim_id, space_id)
);
```

pgvector can store vectors of different dimensions in one untyped `vector` column, but can only
INDEX rows of one dimension, through an expression and partial index. So each space gets its own
index, created with the space:

```sql
CREATE INDEX claim_embeddings_<space>_hnsw ON claim_embeddings
    USING hnsw ((vector::vector(<dimension>)) vector_cosine_ops)
    WHERE space_id = '<space id>';
```

A reader must repeat the cast and the `space_id` predicate exactly, or the planner cannot use the
index. HNSW indexes `vector` up to 2,000 dimensions, which is why 027's 3072 columns have no index;
a 3072 space would index as `halfvec(3072)` instead (up to 4,000). The same shape applies to
`evidence_embeddings` and, for the goal vectors, `workflow_goal_embeddings`; the claim table is the
first.

The rows carry the claim's tenancy the same way every tier-A table does (a declared row, or the
inherited arm from the claim); the migration that adds the table declares it in the tenancy
register.

### Keeping the existing rules per space

- **Retirement.** A CHECK on `claims` cannot read `claim_embeddings`. The retirement paths
  (CLAUDE.md, "Cleanup paths") delete the claim's rows in the same transaction as the statement
  that sets `is_current = false`, and a constraint trigger on `claims` (DEFERRABLE INITIALLY
  DEFERRED, like 375's) refuses a COMMIT that leaves a non-current claim with a row in
  `claim_embeddings`. The same check needs a second constraint trigger, on `claim_embeddings`
  itself: an INSERT of a vector for a claim that is already retired changes no `claims` row, so the
  trigger on `claims` never fires for it (a CHECK on `claims` is checked on every row write, which
  is what `chk_deprecated_no_embedding` relies on today). The `claim_embeddings` trigger refuses a
  row whose claim is not current, as the Sealing guard below does for a sealed claim. Together they
  are the per-space form of `chk_deprecated_no_embedding`.
- **Sealing.** 212's guard is extended to `claim_embeddings`: an INSERT or UPDATE of a row whose
  claim has a `claim_encryption` row is refused, and the seal deletes the claim's rows in its own
  transaction.
- **Column owner, per space.** The owner rule becomes "a provider writes only the space it is
  configured for, and only when its model and weights match that space's row".
  `may_restore_claim_embeddings` becomes a comparison between the configured provider and the
  space, not a fixed `OpenAi` arm.
- **The outbox.** The job payload gains a `space_id`, so a drain embeds into the space it was asked
  for, and declines (leaves pending, as today) a space whose provider it does not have. The pinned
  payload-shape test moves with it, and 375's trigger is re-stated to enqueue one job per space
  that the claim's group is configured for.

### Readers name their space

Every reader of a vector takes a space, not a dimension:

- `recall`, `recall_with_context` and `POST /api/v1/search/semantic` embed the query with the
  provider of the space the viewer's policy allows, and search only that space. A query embedded
  in one space is never compared with vectors of another. `ONLINE_RECALL_DIM` becomes a property of
  the space.
- Themes: a theme's centroid belongs to one space (`claim_theme_centroids(theme_id, space_id,
  centroid)`), and the theme leg of recall reads the centroids of the recall's space.
- `find_workflow` and the hierarchical workflow searches read the goal vectors of their space.
- A space the viewer's policy does not allow is not searched, and recall says which space it
  searched.

### Choosing the space

The provider is chosen by configuration and never by fallback. Today the provider chain falls
through to a mock when no key is set, which is acceptable for a query and destructive for a write.
For a configured space, a provider that cannot start (no weights, a hash mismatch, a loopback
server that does not answer) is a boot failure for a writer, not a silent switch. Every binary that
embeds logs one line at boot naming the provider, model and space it selected.

A local provider runs an open-weights model in-process (ONNX Runtime or candle) or on a loopback
inference server, pinned by model name and weights hash. It is not a hash stub: a stub's vectors
have no semantic neighbourhoods, and recall over them is noise.

### Audits per space

`live_missing`, `stale_present` and `sealed_with_embedding` are each computed per space:

- `live_missing(space)`: current, embeddable claims (CLAUDE.md's population, with the telemetry,
  seal and workflow opt-out exclusions) whose group is configured for `space` and that have no row
  for it;
- `stale_present(space)`: rows of `space` whose claim is not current;
- `sealed_with_embedding(space)`: rows of `space` whose claim is sealed. Must be zero, as today.

## Running a local space

`LoopbackProvider` talks to a Text-Embeddings-Inference (TEI) server on this host. An in-process
runtime (ONNX Runtime, candle) would have added native or large dependencies; the server adds none.

1. Start the server on a loopback address, with the model stored on disk.
2. Register the space on the maintenance login. `model` must equal the `model_id` the server
   reports at `GET /info`, and `weights_hash` is the SHA-256 of the weights file it loaded:

   ```sql
   INSERT INTO embedding_spaces (id, name, provider, model, dimension, weights_hash)
   VALUES (gen_random_uuid(), '<name>', 'local', '<model_id>', <dimension>, 'sha256:<hex>');
   ```

3. Fill it: `embed_backfill --space <name> --local-embedding-url http://127.0.0.1:<port>
   --local-embedding-weights <path>`. `--dry-run` counts the claims without contacting the server.
   Each claim's text is read just before its request, under the same conditions as the selection, so
   a claim retired, sealed, marked as telemetry or opted out of embedding before its turn is not
   sent. A window of one request remains: a claim that changes while its own request is running has
   been sent to the local server. The store checks the same conditions, so its vector is not kept.
   Both cases count as skipped, not failed. `--limit` counts stored
   vectors: a claim that fails is named on stderr and the run goes on to the claims after it, so it
   is tried again by every run but holds up none. A run ends early, with exit code 2, when the
   space is retired or the server stops answering (three requests in a row with no answer, or a
   whole failed page, and then a failed probe).

Retiring or sealing a claim deletes its vectors. A claim made current again (`unmark_duplicate`, an
unseal, a revived workflow step) has none until the next `--space` run.

What the provider checks before it embeds anything: the endpoint is `http` on a loopback IP address
(a hostname, `localhost` included, is refused); the weights file has the space's hash; the server
reports the space's model; a probe vector has the space's dimension. It ignores proxy settings and
follows no redirect. Any failure ends the run with nothing written; no other provider is tried.

After every embedding request it asks for the model again before it returns the vectors, so a server
restarted with another model is refused even when both models have the same dimension.

What it does not prove: that the server loaded the file that was hashed (it checks the name the
server reports, so other weights served under the same name go unnoticed), or that the tokenizer and
pooling settings are the pinned ones. It pins one weights file, not a sharded set. It adds no query
or passage prefix, so a model that needs one is not supported yet.

A space has no vector index until a migration adds its partial HNSW index (see "The store").

## Migration path from today's columns

1. Add the registry, and register the existing columns as two spaces: `openai-3-small-1536`
   (`claims.embedding`) and `openai-3-large-3072` (`claims.embedding_3072`).
2. Add `claim_embeddings` and copy the existing vectors into it, in batches, under the seal and
   retirement guards (copy only current, unsealed claims; the CHECK already guarantees there is
   nothing else).
3. Dual-write: every writer writes both the column and the row until the readers have moved.
4. Move the readers to `claim_embeddings`, space by space, each behind a test that the result set
   is unchanged for the OpenAI space.
5. Stop writing the columns, and drop them in a later release. Until then the null-both rule on the
   columns and the per-space rule on the table both apply.

## Follow-up work, in order

1. **Migration**: the registry, `claim_embeddings`, its per-space index, the retirement and seal
   triggers, tenancy declarations, the copy of the existing columns, undo runbooks.
2. **Provider**: a local provider in `epigraph-embeddings`, selected by configuration, pinned by
   weights hash, with the boot log line; `McpEmbedder` delegating to `EmbeddingService`
   (ef32cdeb); a backfill and re-embed CLI per space.
3. **Readers and audits**: recall, search, themes and `find_workflow` taking a space; the outbox
   payload carrying one; the per-space audits; a recall-quality comparison of the local space
   against the OpenAI space on a fixed query set before any group depends on it.

## Open questions for the operator

- Which space a group may use, and where that policy lives (a group setting, or the egress policy
  of backlog 3980fd41).
- Whether a public claim is embedded into every registered space, or only the OpenAI one.
- Which local model is the first pinned space, and on which hardware it is measured.

# Glossary

Concise definitions for the vocabulary used throughout EpiGraph. Terms are listed alphabetically; each entry links to the file where the concept is treated in depth.

---

## agent

A signing identity that authors claims and edges. Every claim is keyed by `(content_hash, agent_id)` — the agent is half of the canonical identity of every assertion in the graph. Agents are durable: human contributors, ingest scripts, MCP-driven LLMs, and host processes all submit work under stable agent IDs so authorship survives across sessions. [see 02-concepts.md §2 (Agents and signing)](02-concepts.md#2--agents-and-signing)

## atom

The finest-grained extracted unit produced by hierarchical extraction — a single self-contained assertion lifted out of a paragraph. Atoms are the children of paragraphs in the thesis → section → paragraph → atom hierarchy and are the unit at which Dempster-Shafer belief is tracked. [see 02-concepts.md §5 (Hierarchical extraction)](02-concepts.md#5--hierarchical-extraction)

## backlog

A label applied via `submit_claim` (or `memorize`) with `labels=["backlog"]` to file an issue or follow-up item as a claim. Open backlog is queried with `labels=["backlog"], exclude_labels=["resolved"]`; retirement always goes through `resolve_backlog_item`, which creates a `"Resolves <id>: "` resolution claim and patches the original's labels in one call. See [docs/conventions/backlog-retirement.md](../conventions/backlog-retirement.md) for the canonical convention.

## BetP

The pignistic probability: a scalar in `[0, 1]` derived from a Dempster-Shafer mass function by distributing the mass of each focal set uniformly over its singletons. BetP is the standard projection used to order claims by belief and is the primary belief signal EpiGraph exposes. The scalar `truth_value` column is still set on every claim and is the fallback score for a claim with no Dempster-Shafer state; the Bayesian updater that used to maintain it is deprecated. See the LANL Open World DST paper (LA-UR-25-23655) for the standard treatment. [see 02-concepts.md §3 (Beliefs and DST)](02-concepts.md#3--beliefs-and-dst)

## challenge

A first-class objection or counter-claim posted against an existing claim. Challenges are recorded through the MCP `challenges` tool and feed into the belief layer so that disagreement is visible rather than hidden inside prose.

## claim

A row in the `claims` table representing an entity or assertion with stable identity, canonically keyed by `(content_hash, agent_id)`. In the noun/verb split, claims are the nouns — facts, entities, tasks, container existence — while timestamped occurrences are verb-edges. See [docs/architecture/noun-claims-and-verb-edges.md](../architecture/noun-claims-and-verb-edges.md) for the canonical pattern.

## content_hash

The deterministic hash of a claim's normalized content; together with `agent_id` it forms the canonical key for a noun-claim. POSTing a claim with `if_not_exists: true` and a matching `(content_hash, agent_id)` returns the existing row with `was_created: false` instead of inserting a duplicate. See [docs/architecture/noun-claims-and-verb-edges.md](../architecture/noun-claims-and-verb-edges.md) for the dedup semantics.

## DST

Dempster-Shafer Theory: the mass-function-based belief calculus EpiGraph uses for combining evidence under uncertainty. Each atom carries a mass function over a frame of discernment; evidence is combined via discounted Dempster combination, and BetP projects the result to a scalar for ranking. See the LANL Open World DST paper (LA-UR-25-23655) for the practitioner's treatment. [see 02-concepts.md §3 (Beliefs and DST)](02-concepts.md#3--beliefs-and-dst)

## edge

A row in the `edges` table representing a timestamped occurrence or relationship between two entities (claims, agents, or papers). Edges carry `relationship` (the verb), `created_at`, optional `valid_from` / `valid_to`, a `properties` JSONB blob, and optional `signature` / `signer_id`. See [docs/architecture/noun-claims-and-verb-edges.md](../architecture/noun-claims-and-verb-edges.md) for verb-edge semantics.

## evidence

A noun-claim attached to a submission that records the supporting material an agent cited for a claim — quoted text, links, observations. Evidence is linked to the target claim with a `HAS_TRACE` verb-edge so the provenance chain is graph-traversable. See [docs/architecture/noun-claims-and-verb-edges.md](../architecture/noun-claims-and-verb-edges.md) for the noun/verb split that governs evidence and trace.

## experiment

A row in `experiments` that tests one hypothesis claim, linked to it by a `tests_hypothesis` edge. Its results (`experiment_results`) hold the raw measurements, and the analysis of a result files a mass function on the hypothesis. [see 02-concepts.md §7 (The hypothesis and experiment loop)](02-concepts.md#7--the-hypothesis-and-experiment-loop)

## factor

A node in the factor-graph representation of belief propagation: a local function that constrains the mass on one or more atoms. Factors are how DST combination is structured for incremental, message-passing updates rather than a single all-at-once combination.

## frame

The frame of discernment — the finite set of mutually-exclusive hypotheses over which a mass function is defined. For a binary claim the frame is `{true, false}`; for richer claims it can include disjoint alternatives plus the full set representing ignorance. [see 02-concepts.md §4 (Perspectives, frames, themes)](02-concepts.md#4--perspectives-frames-themes)

## hierarchical extraction

The canonical ingest pipeline that decomposes a source into thesis (level 0) → section (level 1) → paragraph (level 2) → atom (level 3), with `decomposes_to` edges linking each level to its children; the source itself is a `papers` row that `asserts` each of those claims. The `extract-claims` skill produces it with `structure_source` (verbatim sections and paragraphs) → LLM atoms → `ingest_document_inline`; `ingest_document` and the two-phase `ingest_document_spine` write the same tree. Flat extraction (the `ingest_literature` CLI) gives recall no tree to draw context from, and Jina embeddings must not go in the primary embedding column. [see 02-concepts.md §5 (Hierarchical extraction)](02-concepts.md#5--hierarchical-extraction)

## hypothesis

A claim labelled `hypothesis`, created by `POST /api/v1/hypothesis` on the `hypothesis_assessment` frame. Experiments test it, their analyses update its belief, and promotion moves its evidence to the `research_validity` frame. [see 02-concepts.md §7 (The hypothesis and experiment loop)](02-concepts.md#7--the-hypothesis-and-experiment-loop)

## MCP

Model Context Protocol — the protocol Claude Code and other LLM clients use to call EpiGraph tools. EpiGraph exposes its MCP surface through the `epigraph-mcp-full` binary, whose tool set lives under `crates/epigraph-mcp/src/tools/` (claims, recall, ds, challenges, themes, workflows, and others).

## methodology

A named, structured procedure or playbook ingested into the graph as a hierarchical claim tree (root methodology claim → steps → sub-steps). Methodologies are the unit by which reusable processes — Renaissance Philanthropy playbooks, ingest protocols, governance routines — are represented and applied.

## noun-claim

A `claims` row treated as an entity with stable identity: at most one row per `(content_hash, agent_id)`, keyed for idempotent re-creation. Lifecycle events and relationships about that entity are recorded as verb-edges, not as new claims. Canonical reference: [docs/architecture/noun-claims-and-verb-edges.md](../architecture/noun-claims-and-verb-edges.md).

## paragraph

A level-2 claim in the hierarchical extraction tree: a contiguous span of source text that sits between its section and its atoms. Paragraphs are the unit the structural context of semantic search is built around (`recall_with_context` searches every embedded claim, then batches in each hit's paper, section, atoms, siblings, corroborating edges, and neighbor paragraphs). [see 02-concepts.md §5 (Hierarchical extraction)](02-concepts.md#5--hierarchical-extraction)

## perspective

A named viewpoint — typically an agent's or a group's — under which belief and challenges can be projected separately. Perspectives let the graph carry disagreement explicitly: the same atom can have different BetP values from different perspectives without one overwriting the other. Rows of `perspective_type` `edge` and `evidence` are internal BBA slots (one per epistemic edge or evidence row, keying its mass function), not viewpoints, and perspective listings omit them. [see 02-concepts.md §4 (Perspectives, frames, themes)](02-concepts.md#4--perspectives-frames-themes)

## pignistic probability

Synonym for BetP: the scalar probability obtained by distributing each focal set's mass uniformly over its singleton elements of the frame. It is the standard decision-theoretic projection from a DST mass function and is the score to rank by; some of the kernel's own queries still order by the scalar `truth_value` (see §3). See the LANL Open World DST paper (LA-UR-25-23655) for derivation. [see 02-concepts.md §3 (Beliefs and DST)](02-concepts.md#3--beliefs-and-dst)

## provenance

The cryptographically-audited trail of every write: each create or patch lands a row in `provenance_log` regardless of whether the write produced a new claim or matched an existing one. Provenance is preserved across the noun/verb split — re-ingest produces new edges and new provenance rows, never a duplicate fact-claim. See [docs/architecture/noun-claims-and-verb-edges.md](../architecture/noun-claims-and-verb-edges.md) for the unchanged-provenance rule.

## recall

The graph's semantic-search entry point, exposed via the `recall_with_context` MCP tool. It performs vector search over every embedded claim, batches in structural context where a hit has it (paper, section, atoms, sibling paragraphs, `CORROBORATES` edges, neighbor paragraphs; a parentless hit omits `paper`), and always returns a `corpus_scope` summary so callers can tell how big the searched corpus was. [see 02-concepts.md §5 (Hierarchical extraction)](02-concepts.md#5--hierarchical-extraction)

## signature

An Ed25519 signature attached to a claim, evidence row or edge by its signer agent, with `signer_id` identifying the key. In-tree writers sign the entity-tagged message `epigraph-sig-v1:<claim|evidence|edge>:` followed by the digest, so a v1 signature cannot be replayed as another entity type's signature. Rows signed before v1 carry a legacy signature over the bare digest, which still verifies for claims and is reported as `legacy`; a legacy signature binds no type, so it CAN be replayed onto a same-digest row of another type, which is why it is reported. Edge signatures are defined and verifiable, v1 only; no edge writer emits them yet. (Packet envelope signatures, canonical JSON over the `PacketSignable` structs, are a separate, untagged scheme and the only canonical-JSON signature in use.) [see 02-concepts.md §2 (Agents and signing)](02-concepts.md#2--agents-and-signing)

## supports

A verb-edge `relationship` value indicating that the source claim's content lends evidential weight to the target claim. `supports` is one of the core epistemic relations alongside `CORROBORATES`, `CHALLENGES`, and `DERIVED_FROM`; `supports` is overloaded historically (Episcience separates epistemic and dependency edges into different tables; EpiGraph conflates them via `supports`). [see 02-concepts.md §1 (Noun-claims vs verb-edges)](02-concepts.md#1--noun-claims-vs-verb-edges)

## synthesis

A claim that integrates or summarises several upstream claims, typically produced by an LLM extraction step that consumes a paragraph and emits both atomic facts and a synthesised summary. Synthesis claims are linked to their inputs via `DERIVED_FROM` verb-edges so the upstream chain is recoverable. [see 02-concepts.md §5 (Hierarchical extraction)](02-concepts.md#5--hierarchical-extraction)

## theme

A cluster label that groups semantically-related claims into a named higher-level topic. Themes are stored in `claim_themes`, surfaced by the `themes` MCP tool, and used to navigate the graph at a coarser granularity than individual atoms. [see 02-concepts.md §4 (Perspectives, frames, themes)](02-concepts.md#4--perspectives-frames-themes)

## verb-edge

An `edges` row treated as a timestamped occurrence or relationship between entities, with the `relationship` field carrying the verb and `properties` carrying event metadata. Re-occurrence of the same event creates a new verb-edge, not a duplicated noun-claim. Canonical reference: [docs/architecture/noun-claims-and-verb-edges.md](../architecture/noun-claims-and-verb-edges.md).

## workflow

A stored, re-runnable procedure represented in the graph as a hierarchical claim tree (`store_workflow` / `improve_workflow` MCP tools). Workflows differ from methodologies in operational stance: methodologies are normative playbooks, workflows are executable sequences an agent can step through.

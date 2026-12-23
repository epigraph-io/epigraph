# Label-family dedup: removed from the kernel

The kernel no longer plans or applies dedup over a label family. It had five
MCP tools for that (`plan_label_dedup`, `probe_label_dedup`,
`apply_label_dedup`, `revert_label_dedup`, `label_dedup_index_view`) over the
pure engine `epigraph_engine::label_dedup`. Which items of an index are
duplicates is a rule of the feature that keeps the index, not of the kernel.

The last commit that has them is `3bf12eaa193c56ef2f3a770dab5922cdda94a4b8`.
A feature that wants the planner takes it from there:

- `crates/epigraph-engine/src/label_dedup/` and its tests: pure, no database;
- `crates/epigraph-mcp/src/tools/label_dedup.rs`: the profile sources, the
  ownership checks and the write units;
- `docs/conventions/label-dedup.md`: the full contract;
- `ClaimRepository::list_all_by_labels_ordered_by_id`,
  `current_state_locked` and `session_may_mark_conn` (epigraph-db): the
  repository reads only those tools made.

What the kernel keeps:

- `mark_duplicate` marks a duplicate, and `unmark_duplicate` reverses it. A
  mark `apply_label_dedup` made is an ordinary mark (its identity edge says
  `tool: "label_dedup"`), so it is un-marked the same way, one claim at a time.
- `update_labels` writes labels.
- `ClaimRepository::marked_duplicates_of` reads every duplicate of a canonical,
  down a chain, for a caller inside the kernel.

See [duplicates-and-index-hygiene.md](duplicates-and-index-hygiene.md).

# Prompt snapshots are named parts

Status: implemented by migration 459 (backlog e869518f), kernel half. The host
half (sending parts by name) is a separate change.

## Problem

`agent_prompt_snapshots` (migration 161) had one column per prompt file of one
host product, plus that product's folder, version and build columns. Another
host could not attest its prompt, and a fifth file needed a kernel migration.

## Shape

| Before | After |
|---|---|
| `identity_md`, `global_claude_md`, `group_claude_md`, `learned_md` | rows of `agent_prompt_snapshot_parts (snapshot_id, part_name, blob_hash)` |
| `group_folder` | `context_key`: supplied by the host; compared, never interpreted |
| `runner_version`, `host_sha` | `host_meta`: a JSON object, stored and returned, never decided on |
| one row per (agent, folder, model, the four hashes, in_prompt, refused) | one row per (agent, context, model, `parts_key`) |

`parts_key` is a SHA-256 over one line per part in name order, `name:blob_hash`
or `name:refused`, and then `in_prompt` (`epigraph_prompt_parts_key`). It lets a
plain unique constraint cover a set of child rows, and it keeps the index row
small whatever the number and length of the names. The registration computes
it, and two triggers keep it true. One on the child table checks at the end of
every insert statement that the snapshot's stored parts hash to its
`parts_key`, so a part cannot be added to a recorded snapshot and a set cannot
be written in halves. One on the snapshot checks the same at commit, so a
snapshot cannot be recorded without its parts.

`host_meta` is not part of the key: a new host build with an unchanged prompt
is the same snapshot, as before, and the row keeps the first start's metadata.
It is stored as sent, nulls included; absent or `null` is `{}`. The old document
form drops its two keys when they are null.

A part name matches `^[a-z][a-z0-9_]{0,62}$`; a snapshot has at most 64 parts.
A refused file is named in `blob_refused` and has no part row. An absent file
is not recorded.

## The registration document

    {
      "parts": {
        "<name>": {"blob_hash", "raw_size", "codec", "content"}
                | {"refused": true}
                | null
      },
      "host_meta": { ... },
      "in_prompt": { "<name>": true, ... },
      "group_id": ...,            optional
      "frames_reconciled": ...    optional
    }

The host passes its context key as the fifth argument of
`epigraph_register_agent_identity`, where the folder went before.

The document from before 459 (the four files, `runner_version` and `host_sha`
at the top level) is still accepted. The same files in either form are the same
snapshot, so moving a host to `parts` creates no new row, provided it keeps the
same four names. A document that mixes the forms is refused (22023).

## What does not change

- Every existing row keeps its id, so `agent_succession` and
  `paper_ingest_records` need no change.
- `epigraph_agent_prompt_snapshot_at`, and so the `prompt_snapshot` a claim
  read returns.
- The columns `epigraph_agent_prompt_history_meta` returned before: they are
  derived from the parts, and the new ones are appended.

The REST listing (`GET /api/v1/agents/:id/prompt-history`) does change: a
snapshot has `context_key`, `host_meta` and a `files` object keyed by part
name, without entries for absent files.

## The count guard

The reshape rewrites append-only history, and it was approved for a known set
of rows. The migration counts them again and refuses any number but the
recorded count, `c_expected` in its guard.

A fresh database has no rows and must migrate too. Zero rows alone does not
prove a database is fresh, because a truncated or half-restored one also shows
zero. A registration leaves three other traces: `agent_succession` rows,
`agent_prompt_blobs` rows and `agent.identity_registered` security events. Zero
snapshots is accepted only when all three are absent as well.

Every changed prompt adds a row, so count again right before deploying. If the
number moved, 459 refuses; review the new rows and correct the recorded count
in the file before it is applied. An installation with another count is refused too and
needs the same review.

## Deploy order

1. Migration 459. Hosts and APIs from before it keep working.
2. The kernel binaries. They read the new columns, so they need 459.
3. The host that sends `parts`. A kernel without 459 refuses it (22023).

Undo in the reverse order, ending with `docs/runbooks/459-undo.sql`. It refuses
once a snapshot exists that the four columns cannot hold.

A later migration can drop the old document form and the derived columns once
no deployed host or API uses them.

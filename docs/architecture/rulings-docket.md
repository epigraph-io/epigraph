# The Rulings Docket: a kernel governance surface

**Status:** Canonical (backlog e5791910; 2026-12-19)

## 1. The decision

The kernel owns decision records. The Rulings Docket stays in this repository
as a governance feature and does not move to a plugin.

A decision record has three parts, each an ordinary claim:

- an **item**: the question to decide. `RulingsDocketRepository`'s module doc
  (`crates/epigraph-db/src/repos/rulings_docket.rs`) defines which claims are
  items;
- a **dossier**: the background, options and recommendation for one item;
- a **ruling**: the choice a registered human operator made, linked from the
  item by a `RESOLVED_BY` edge.

## 2. Where it lives

| Part | Where |
|---|---|
| Reads | `epigraph-db` `repos/rulings_docket.rs` |
| Shared logic, reads and writes | `epigraph-service` `rulings_docket/` |
| HTTP | `/api/v1/rulings/...` (`epigraph-api` `routes/rulings_docket.rs`, `routes/rulings_record.rs`) |
| MCP | `docket_list`, `docket_item`, `docket_file_item_with_dossier`, `docket_put_dossier`, `docket_record_ruling` |
| Import | `import_rulings_docket` (`epigraph-cli`), over the HTTP write routes |
| Pages | the Explorer's `/rulings` ([`services/explorer/README.md`](../../services/explorer/README.md)) |

### Who may write each part

| Part | Who |
|---|---|
| Item, dossier | any writer of the team, agents included |
| Ruling | a registered human operator who writes the team, on their own token |

Both front ends refuse a token that is not the person's own (an agent
client's, or a delegated run's). The shared core then asks the database
whether the caller is registered, in its gate and again on the write
transaction. A program holding a person's own sign-in passes.

## 3. Why the kernel

The docket is a thin layer over claims and edges, and every team's decisions
can use it. It has no tables of its own, so there is little to separate: a
plugin would add a process and a federation hop for five tools.

## 4. What keeps it small

The reasons above are also its limits. A change that gives the docket its own
tables, or makes other kernel code depend on it, no longer fits this decision
and needs a new one.

# MIRA independence: the core never depends on MIRA

**Status:** Canonical (backlog 1116d02e; 2026-12-19)

## 1. The rule

EpiGraph never depends on MIRA. MIRA is one exchange format that EpiGraph can
import from and export to, and the work stays on the adapter's side:

- the kernel, the HTTP API, the MCP server, the CLI, the jobs and the database
  migrations name no MIRA IRI or term, and never fetch a MIRA context or shape
  at run time;
- a MIRA adapter (the `mira-bridge` package) lives in its own package or
  repository. It writes to and reads from EpiGraph only through the public REST
  and MCP API and the native grammar, mapping MIRA records onto native kinds.
  Nothing in the kernel is keyed to MIRA: no table, column, label family,
  edge type, route or tool exists for it;
- the workspace never depends on the adapter, so the build and the full test
  suite always run with the adapter absent.

An adapter may store what it needs as ordinary data through the public API:
for example, the MIRA IRI of an imported record in a crosswalk row under a
scheme name it chooses. The kernel treats that row like any other scheme's and
has no code path that checks for the name.

## 2. What the check refuses

`.github/scripts/mira-independence-lint.py` reports, per file and line:

| Class | Pattern | Catches |
|-------|---------|---------|
| M1 | `mira-science` (any case, any suffix) | the `purl.org/mira-science` vocabulary namespace, versioned or not; a run-time fetch of a context or shape from the `MIRA-science` organisation |
| M2 | `mira:` (lowercase, not after a letter, digit, `_`, `.` or `-`) | a MIRA prefixed name (`mira:Claim`) or prefix declaration |
| M3 | `discoursegraphs.com`, `dg_base` (any case) | the Discourse Graphs base vocabulary MIRA builds on |
| M4 | `mira-bridge`, `mira_bridge` (any case, any suffix) | a Cargo or Python dependency on the adapter or on a split-out part of it (`mira-bridge-core`), an import, a path |

The bare word "mira" is not a finding: it is a person's name in an
`experiments/` fixture, and a word in prose is not a dependency. M2 is
case-sensitive because a prefixed name is, so "MIRA:" in a sentence passes.

## 3. Where it applies

The check reads the tracked files under `crates/`, `migrations/`,
`tests/engine-integration/`, `.sqlx/` and `ns/` (EpiGraph's own record
vocabulary), the root `Cargo.toml` and `Cargo.lock`, where a dependency on the adapter would first appear, and the
root `calibration.toml`, the evidence-type and methodology vocabulary that
`epigraph-engine` embeds with `include_str!` and so ships in the kernel. It
does not read the docs, `CLAUDE.md` (which state this rule and so must name the
patterns), `.github/` (the lint and its fixtures), `experiments/`, `scripts/`,
`services/` or the other `tests/` trees.

The same rule applies to episcience, which builds on the kernel. This check
reads this repository only; episcience's check belongs in that repository's
own CI.

## 4. How it runs

The check is the `LiveRepository` test in
`.github/scripts/tests/test_mira_independence_lint.py`, which CI's `plan` job
collects in its blocking `python3 -m unittest discover -s .github/scripts/tests`
step on every pull request. Run it locally with
`python3 .github/scripts/mira-independence-lint.py` from the repository root
(exit 1 on a finding).

A finding is fixed by moving the code to the adapter's side, not by widening
the lint's exclusions. If a pattern ever matches something that is not MIRA,
narrow the pattern in the lint and add the case to its tests, in the same
change and with the reason in the commit.

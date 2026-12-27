# Audit: two axum majors in one workspace (axum 0.7 and 0.8)

**Status:** point-in-time audit, written 2026-11-30: a measurement and
recommendation (backlog 36ca3f92, split 3/3 of ffa0428a). Docs only: nothing
here changes the build. Measured on the tree of the change that adds this
file, which also moves the shared third-party pins into
`[workspace.dependencies]` (backlog 013f9bd6) and the LLM client factory into
`epigraph_service::llm` (backlog 365f85a4).

**Update 2026-12-24:** the two independent parts of section 4 have landed: the
API's `tower-http` is on 0.6 (one version in `Cargo.lock`) and `axum-test` is
gone. The measurements below are from before that and are left as written.

## 1. Who links which major

| Major | Direct dependents | Why |
|---|---|---|
| axum 0.7.9 (`[workspace.dependencies]`, `macros`) | `epigraph-api` (normal), `epigraph-cli` (dev only) | the HTTP API's router, extractors and middleware |
| axum 0.8.8 | `epigraph-mcp` (normal, `axum = "0.8"`), `epigraph-api` (dev only, renamed `axum08`, for `tests/elevation_acceptance.rs` and `tests/run_token_grant.rs`) | the MCP server's streamable-HTTP transport and its auth layer |

`cargo tree -i axum@0.8.8 -e normal,build,dev --locked` lists `epigraph-mcp`
as the ONLY package that depends on axum 0.8 (plus `epigraph-api`'s dev
rename). rmcp 3.9 itself does not depend on axum in this graph, so the
comment on `epigraph-mcp`'s `axum = "0.8"` line ("matches rmcp's
streamable-http-server dep") describes an earlier rmcp, not a constraint
today. The two majors never meet in one `Router`: the API's `server` binary
does not mount an MCP router (docs/architecture/crate-layering.md, section 3),
and the MCP server ships as its own binary. They meet only in the build
graph, because the API's `db` feature depends on `epigraph-mcp`, so every
`server` build compiles both.

## 2. The four measurements

### 2.1 `/:param` route paths (the 0.7 path syntax that 0.8 rejects)

axum 0.8 changed the path-parameter syntax from `/:id` to `/{id}`, and a
`/:id` route panics at router construction on 0.8. Counted as string literals
that are the first argument of a `.route(` call, under `crates/*/src`:

| | Count |
|---|---|
| `.route(` registrations whose path has a `/:param` segment | **228** (all in `epigraph-api`) |
| distinct paths among them | 136 |
| `/:param` segments in those paths | 242 |
| `.route(` registrations using `/{param}` | 0 |
| files holding them | 10: `routes/mod.rs` 200, `routes/challenge.rs` 11, `routes/workflows.rs` 6, `routes/versioning.rs` 2, `routes/claims.rs` 2, `routes/webhooks.rs` 2, `routes/negative_tests.rs` 2, `routes/policies.rs` 1, `routes/events.rs` 1, `routes/edges.rs` 1 |

Outside `src/`, counted the same way: 13 more registrations in 7 test files
under `crates/*/tests`. `epigraph-mcp` has no path-parameter routes at all.

### 2.2 `#[async_trait]` `FromRequestParts` impls (0.8 drops `axum::async_trait`)

axum 0.8 removed its `async_trait` re-export: extractor traits use native
`async fn` in traits, and an `#[axum::async_trait]` impl no longer compiles.

| | Count |
|---|---|
| `#[axum::async_trait] impl … FromRequestParts` sites in source | **5**, all in `crates/epigraph-api/src/middleware/bearer.rs` |
| impls after macro expansion | 9: the `require_scope_extractor!` macro (one site) expands to 5 (`RequireScopeAdmin`, `RequireScopeWrite`, `RequireScopeWebhooksWrite`, `RequireScopeGroupsWrite`, `RequireScopeGroupsAdmin`), plus `RequirePrincipal`, `UnelevatedViewer` (`db`), and `ViewerExtractor` twice (one `db`, one `not(db)`) |
| `FromRequest` (body) impls | 0 |

The other `#[async_trait]` attributes in `epigraph-api` (OAuth providers,
token, embedding restore) are the `async-trait` crate on the crate's own
traits, not axum's, and are unaffected.

### 2.3 Build time attributable to the duplicate stacks

`cargo build --timings --locked -j 8 -p epigraph-api --bin server` (debug
profile, cold and empty target directory, a 16-core Linux build host). The
`server` binary links both majors. 564 units; summed unit time 337.9 s;
wall clock 122 s.

| Unit (lib) | 0.7 stack (s) | 0.8 stack (s) |
|---|---|---|
| `axum` 0.7.9 / 0.8.8 | 2.21 | 2.23 |
| `axum-core` 0.4.5 / 0.5.6 | 1.11 | 0.87 |
| `axum-macros` 0.4.2 (0.7 only; mcp does not enable `macros`) | 0.83 | |
| `matchit` 0.7.3 / 0.8.4 | 0.13 | 0.18 |
| `tower-http` 0.5.2 (the API's pin) / 0.6.11 (reqwest's, see below) | 0.63 | 0.19 |
| **sum** | **4.91** | **3.47** |

Unifying on 0.8 removes the 0.7 column: about **4.9 s of summed unit time,
1.5 % of the 337.9 s**. These are leaf crates that compile in parallel with
much larger ones (`epigraph-api` 51.8 s, `epigraph-mcp` 31.7 s, rmcp 9.8 s),
so the wall-clock saving is smaller than 4.9 s; the timings do not isolate it.
tower-http 0.6.11 stays whatever axum does, because reqwest 0.12 and 0.13
pull it in, so the tower-http duplicate can be removed on its own by moving
the API's `tower-http` pin from 0.5 to 0.6 (axum 0.7 does not constrain it).

Not measured: the release profile, and the dev-only duplicates in 2.4
(`axum-test` 14 and the tower 0.4 it pulls in), which only test builds pay.

### 2.4 The `cargo tree -d` duplicate list

`cargo tree -d --locked -e normal,build`, reduced to packages present at more
than one version (a package listed twice at ONE version is a host/target
feature split, not a duplicate):

- **axum / tower stack:** `axum` 0.7.9, 0.8.8; `axum-core` 0.4.5, 0.5.6;
  `matchit` 0.7.3, 0.8.4; `tower-http` 0.5.2, 0.6.11; `reqwest` 0.12.28,
  0.13.5 (0.13 is rmcp's client transport, unrelated to axum).
- **everything else:** `base64` 0.21.7, 0.22.1, 0.23.1; `block-buffer`
  0.10.4, 0.12.1; `const-oid` 0.9.6, 0.10.2; `cpufeatures` 0.2.17, 0.3.0;
  `crypto-common` 0.1.7, 0.2.2; `darling` / `darling_core` / `darling_macro`
  0.23.0, 0.24.1; `digest` 0.10.7, 0.11.3; `fixedbitset` 0.4.2, 0.5.7;
  `getrandom` 0.2.17, 0.3.4, 0.4.3; `hashbrown` 0.12.3, 0.14.5, 0.15.5,
  0.16.1; `indexmap` 1.9.3, 2.13.0; `itertools` 0.10.5, 0.13.0; `nom` 7.1.3,
  8.0.0; `pastey` 0.1.1, 0.2.1; `petgraph` 0.6.5, 0.7.1; `rand` 0.8.6,
  0.9.3, 0.10.2; `rand_chacha` 0.3.1, 0.9.0; `rand_core` 0.6.4, 0.9.5,
  0.10.1; `rustc-hash` 1.1.0, 2.1.1; `sha2` 0.10.9, 0.11.1; `syn` 2.0.114,
  3.0.9; `thiserror` / `thiserror-impl` 1.0.69, 2.0.18; `webpki-roots`
  0.26.11, 1.0.11.

With dev-dependencies included (`cargo tree -d --locked`), the axum/tower
stack adds `tower` 0.4.13, 0.5.3 (0.4 through `axum-test` 14, which targets
axum 0.7, and through tonic in the optional `otel` build) and `http` 0.2.12,
1.4.0 (through `axum-test`'s multipart dependency). `axum-test` is declared
in `epigraph-api`'s `[dev-dependencies]` but no file names `axum_test`
(`grep -rn axum_test crates/` matches nothing), so deleting that one line
removes `axum-test`, the dev-only `tower` 0.4 path through it and `http` 0.2
from the dev graph, independently of any axum move.

## 3. Options

**Unify per route file.** Not available as stated. One crate links one
`Router` type per major, and `epigraph-api` registers its routes in one
table (`routes/mod.rs` holds 200 of the 228 registrations) whose handlers
all take the extractors defined once in `middleware/bearer.rs`. Moving one
route file to 0.8 would need a second `Router<AppState>`, a body-type adapter
between `axum-core` 0.4 and 0.5 to nest it, and both majors' copies of every
extractor. That adds coupling for no build-time win, since both stacks stay
linked until the last file moves.

**Migrate `epigraph-api` (and the CLI's dev dependency) to 0.8 in one
change.** The work is mechanical and bounded by the counts above:
- rewrite 228 + 13 `/:param` registrations to `/{param}`;
- drop `#[axum::async_trait]` from 5 impl sites;
- delete the unused `axum-test` 14 dev-dependency (section 2.4);
- point `[workspace.dependencies] axum` at 0.8 and delete the `axum08` dev
  rename.
Three behaviour changes need a review rather than a rewrite:
- 0.8's `Option<T>` extractor now goes through `OptionalFromRequestParts`
  (a rejection is an error, not `None`).
- A leftover `/:param` route panics when the router is built, so any test
  that builds the full router fails on a missed one.
- Code that reads a route template as a string changes output, and nothing
  fails on it. `middleware/elevated_access.rs::record_elevated_access`
  records `MatchedPath` as the elevated-access `surface` (`"POST
  /api/v1/claims/:id/assess"`), so after the move new records read `{id}`
  and no longer match older ones or a query written against them; the
  migration must decide whether to rewrite old surfaces or accept both
  spellings. `elevated_write_refusal` compares `MatchedPath` to
  `ELEVATED_NON_GET_ALLOWLIST` by exact string; no entry has a parameter
  today, but one added later must use the 0.8 spelling or it is refused
  (fail-closed). `serving.rs::loggable_path` writes its own `/:id` and
  `:ticket` redaction labels, which should follow the new spelling for
  consistency. The `/:id` literals in the `elevated_access.rs` unit tests
  and the `mutating_route_scope_lint.rs` fixtures move with the rewrite.

**Accept two majors.** The measured cost is about 4.9 s of summed debug-build
unit time (1.5 %), less in wall clock, and the two majors never share a
router, so there is no correctness hazard between them.

## 4. Recommendation (a backlog item for the operator to file)

> **Title:** chore(api): move epigraph-api to axum 0.8 in one change, and
> tower-http to 0.6, so the workspace links one axum major.
>
> **Why:** the API is the only normal axum 0.7 user; the MCP server is
> already on 0.8. The build-time saving is small (about 4.9 s summed debug
> unit time, 1.5 % of a `server` build), so this is NOT a build-time item.
> The reasons to do it are the next axum upgrade (one major to follow, not
> two), and removing the `axum08` dev rename and the second extractor model
> from the test suite.
>
> **Scope:** the four bullets in section 3, and the three behaviour
> changes listed under them (the recorded elevated-access `surface` is the
> one that needs a decision). Not per route file (section 3).
> Two parts are independent and can land first on their own: the tower-http
> 0.5 to 0.6 move, and deleting the unused `axum-test` dev-dependency.
>
> **Priority:** P4. Until it lands, accept two majors. Re-measure if
> `epigraph-api` ever mounts an MCP router in-process, because then the two
> majors would meet in one binary's request path.
>
> **Done when:** `cargo tree -d -e normal,build --locked` lists no second
> `axum`, `axum-core`, `matchit` or `tower-http`, and the API's tests that
> build the full router pass.

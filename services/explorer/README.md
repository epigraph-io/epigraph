# epigraph-explorer — web UI and BFF for EpiGraph

The EpiGraph Explorer lets people browse the EpiGraph knowledge graph in a
browser. It renders pages on the server for claims, their evidence, belief,
history and provenance, and for agents, frames and evidence records. It also
shows search results and graph views (ego graph, themes, communities,
neighbourhoods). A small JSON surface under `/bff/*` feeds the client-side
graph canvas.

It is a **backend-for-frontend**. It holds no data. Every read goes to
`epigraph-api` with the signed-in viewer's own bearer token, so the API's
per-viewer visibility decides what each viewer sees: a row the viewer may not
read is **absent** from the response, never blanked. The Explorer never uses a
service token of its own.

- Crate and binary: `epigraph-explorer` (Rust, axum 0.8, askama templates).
- Standalone crate: it has its own empty `[workspace]`, its own `Cargo.lock`
  and its own `target/`. It is not a member of the kernel workspace, so root
  `cargo … --workspace` commands never build it. CI:
  [`.github/workflows/explorer.yml`](../../.github/workflows/explorer.yml).
  Local gate: `scripts/verify.sh`.
- Default port: `8096`. It binds `127.0.0.1` only. The other loopback ports
  are taken: 8080 is the API, 8000 nli, 8090 episcience, and 8093/8094 the
  federation extensions.
- Design contract: `docs/superpowers/plans/2026-09-15-epigraph-explorer-impl-plan.md`
  (this overrides the spec where they disagree). The spec is
  `docs/superpowers/specs/2026-09-15-epigraph-explorer-ui-design.md`.

## Architecture

```
                      https://explorer.example.com
  browser ─────────────────────▶ Caddy (public edge)
     │                             │  its OWN site block: the Explorer gets
     │   /*                        │  an origin to itself (Operator setup §5)
     │                             ▼
     │                   epigraph-explorer  127.0.0.1:8096
     │                     • askama pages + /bff JSON + /static (compiled in)
     │                     • in-memory sessions (access + refresh token)
     │                     • one global upstream semaphore, per-call timeout
     │                             │  Authorization: Bearer <viewer's token>
     │                             │  /oauth/token, /oauth/revoke (no bearer)
     │                             │  EPIGRAPH_API_URL (loopback)
     │                             ▼
     │   /oauth/authorize  epigraph-api  :8080   (api.example.com, its own
     └─────────────────────▶   /api/v1/*  ── reads, filtered per viewer
        (top-level              /oauth/*   ── authorization server
         navigation, to                   │
         EPIGRAPH_OAUTH_BASE_URL)         │
                                          ▼
                              Google OIDC (email allowlist)
```

- **Pages** are server-rendered HTML. Each page makes several upstream calls
  concurrently. A failed optional sub-call shows up as an "unavailable"
  section, and the rest of the page still renders.
- **`/bff/*`** returns the same data as JSON for the graph canvas
  (`static/graph.js`, a hand-written SVG force layout). No third-party
  JavaScript is loaded.
- **Assets.** Everything is compiled into the binary: templates at compile
  time, and every file under `static/` through `build.rs`. Asset URLs carry a
  content hash and are served as immutable. The deployable artifact is the
  binary alone.

### Routes

The Explorer serves every route both at the root and under the configured
base path, so it works behind either `handle_path` or `handle`. Every link it
generates includes the base path.

| Route | What it shows |
|---|---|
| `GET /` | Corpus counts, theme overview, community overview |
| `GET /search?q=&mode=semantic\|label\|evidence&page=` | Search results |
| `GET /claim/{id}` | A claim: belief, evidence, challenges, provenance, grouped outlinks, placement |
| `GET /claim/{id}/history` · `/provenance` · `/graph` | Version history · derivation chain · graph canvas |
| `GET /theme/{id}` · `/community/{id}` · `/neighborhood/{id}?mode=` | Clustering views (not permalinks; see Caveats) |
| `GET /agent/{id}` · `/frame/{id}` · `/evidence/{id}` | Entity pages |
| `GET /rulings?status=open\|ruled\|moot\|all&label=&after=` · `/rulings/item/{id}` · `/rulings/clusters?status=` | The Rulings Docket, read-only (see below) |
| `GET` · `POST /rulings/item/{id}/rule` | The ruling form (step-up `claims:write`, CSRF-protected; see Rulings Docket) |
| `GET` · `POST /claim/{id}/challenge` · `/claim/{id}/labels` · `/claim/{id}/supersede` | The three claim actions: form, confirmation, result (step-up `claims:write`, CSRF-protected; see Claim actions) |
| `GET /auth/step-up?return_to=` | Ask the signed-in viewer to grant `claims:write` for this session (the ruling form's "Rule", and the claim actions) |
| `GET /atlas` | The Atlas: a zoomable map of regions, themes and claims (Topics view). Deep links are `/atlas#c-<32 hex claim id>`, `#tc-<…>` (that claim in its theme's Timeline) and `#xc-<…>` (its source in the theme's Sources) |
| `GET /bff/claim/{id}` · `/bff/search` · `/bff/graph/ego/{id}?max_degree=` · `/bff/themes` · `/bff/communities` · `/bff/neighborhood/{id}` | JSON for the canvas |
| `GET /bff/atlas/layout` · `/bff/atlas/theme/{id}/claims` · `/bff/atlas/claim/{id}` · `/bff/atlas/links` · `/bff/atlas/search` · `/bff/atlas/resolve/{key}` | JSON for the Atlas, every response `private, no-store` |
| `GET /bff/atlas/sources?map=&theme_id=&kind=&after=&limit=` · `/bff/atlas/timeline?map=&theme_id=&from=&to=&after=&limit=` | JSON for a theme's Sources and Timeline panels (P3b, P3c), over the kernel's `GET /sources/overview` and `GET /claims?theme_id=&include_links=true`, or with `map` (a key of the page's map list) over `GET /atlas/maps/{map}/themes/{id}/sources` and `/claims`; an API without those routes or filters is a 503 that says so |
| `GET /bff/atlas/timeline/sources?ids=` | JSON: the source of each of up to 25 claims, for the Timeline's lanes per source; one `GET /claims/{id}` each, three at a time, so the page asks only when the viewer picks the lanes |
| `GET /auth/login` · `GET /auth/callback` · `POST /auth/logout` · `POST /auth/redeem` | Sign-in (see Security model) |
| `GET /health` | Liveness: `{"status":"ok","version":"…"}` |
| `GET /static/{path}` | Compiled-in CSS/JS |

Every HTML page except `/health`, `/auth/*` and `/static/*` needs a session.
An anonymous page request gets a 303 to `/auth/login?return_to=…`, and an
anonymous `/bff/*` request gets a JSON `401 {"error":"unauthorized"}`. The one
exception is `/claim/{id}`. For an anonymous visitor it returns **200** with a
sign-in prompt and OpenGraph tags, because a redirect would unfurl in chat
apps as a login page. `/atlas` does the same, and its sign-in link keeps the
`#c-…` fragment in `return_to`.

A theme's panel offers **Sources** (papers with their authors and DOI link,
agents that filed claims directly with the people they filed them for, web
domains, each with the claims the viewer
can read; when the people cannot be looked up in time, the list is shown
without them and says so) and **Timeline** (the theme's current claims by filing date, ticks by year, quarter, month, week or day, and arcs from the earlier
to the later of two linked claims, toned support or oppose by relationship).
The Timeline zooms and pans with buttons, down to two days. Selecting a claim
frames it with the claims it links to and writes a `#tc-…` link. Claims sit
on one lane, or on **one lane per source**: the document whose ingest created
the claim, else the person the filing agent is bound to, else the agent. With
more than twelve sources, the eleven with the most claims get a lane each and
the rest share one. Claims whose source is not known keep a lane of their own. A
claim's panel opens the claim in either view.
With a map list (`data-atlas-maps`) both show what the picked map draws in the
theme, as far as the viewer can read it: every read names the map, a `#tc-…` or
`#xc-…` link takes the theme from the map's own claim lookup, and picking
another map closes the view. Without a map list they show the viewer's own
claims in the theme. Their rules are pure
functions in `static/atlas_views.js`, tested with
`node --test js-tests/atlas_views.test.cjs`; `js-tests/atlas_panel.test.cjs` runs
the panel itself (`static/atlas.js`) over a stand-in DOM. Links are drawn within
and between the loaded pages of up to 100 claims; over an API that keeps links
within a page, the panel says so.

A claim's panel has a **Provenance** section, from the kernel's `authored_by`
block on `GET /claims/{id}`, which `/bff/atlas/claim/{id}` reads once the
claim's context has loaded (or reuses as its fallback when the context read
fails; a refused claim is never read again). For a claim that a document's ingest created, it
shows the document (linked only through a DOI) and its authors. Authors who
are still awaiting countersignature, and authors a later ingest added, are
listed apart and never as authors. It also shows the ingestion note: by whom,
using which model, and on what date. For a claim an agent filed directly, it
names the human, then the agent. Both kinds end with the filing date and the
other documents that recorded the claim (by title and DOI only). The
creating document carries at most 50 names across its three author lists,
primary authors first, and a row says when names were left out. The whole
section stays under a byte budget, so long names degrade this section rather
than the panel. The model and the prompt snapshot
appear only when the kernel shows them to this viewer. An API without the
block leaves the section unavailable, and the rest of the panel is unaffected.
The rules are `provenanceRows` in `static/atlas_views.js`. Not built yet: the
full-screen Sources and Timeline of the design (a lane per theme, a zoomable
Sources view), supersede chains, and tours.

The Atlas draws on a canvas with a few d3 modules (`d3-color`,
`d3-interpolate`, `d3-ease`, `d3-hierarchy`, `d3-dispatch`, `d3-timer`,
`d3-quadtree`, `d3-force`). They are vendored, unmodified, under
`static/vendor/` with their ISC licences in `static/vendor/LICENSE-d3.txt`,
and served from this origin like every other asset, so the CSP stays
`script-src 'self'`.

### Rulings Docket

`/rulings` lists the docket: current claims, not labelled `operator-ruling`
or `decision-record`, that carry `docket`, or both `decision` and `backlog`,
or `decision-needed` or `graph_conflict`, or have a dossier or a ruling (the
API's definition; a `decision`-only claim is a record until a dossier or a
ruling puts it on the docket), in an Open, Ruled, Moot or All tab,
optionally narrowed to the items carrying `decision`, `decision-needed` or
`graph_conflict`, 25 per page with an Older link;
each row shows its dossier's recommended option.
`/rulings/item/{id}` shows one item's dossier (question, background, stakes,
the options with their consequence, effort and follow-up, the recommendation
and its rationale, the evidence context with each entry's kind, title, ref,
excerpt and why, the ref linked to the claim page when the entry cites a
claim, and the conflict cluster), its current ruling, every ruling newest
first, and the item's earlier dossiers. `/rulings/clusters` groups the
`graph_conflict` items by their dossier's cluster; an item without one stands
alone.

All three read the kernel's docket read API (`GET /api/v1/rulings/docket`,
`/rulings/docket/{item_id}` and `/rulings/clusters`) as the signed-in viewer,
so a viewer outside the team that owns the dossiers and rulings sees the items
with none of them. An API that does not serve those routes yet (a 404) leaves
the section unavailable with a sentence that says so; an item page uses one
sentence for every 404, so it does not reveal whether an item the viewer
cannot read exists.

#### Recording a ruling (step-up)

Browsing stays read-only: every page and BFF call carries the session's
`claims:read groups:read` token. Recording a ruling is a **step-up**. It and
the claim actions (below) are the only writes the Explorer can make:

1. The item page's **Rule** link (`GET /rulings/item/{id}/rule`) sends a
   session that holds no live write grant to `GET /auth/step-up`, which runs
   the same authorization-code flow as sign-in (PKCE, `state`, the pre-auth
   binding cookie) asking for `claims:write` **alone**. Inside the Notion
   embed it offers a new tab instead.
2. The callback creates no session and sets no cookie. It refuses, and
   revokes what upstream issued, unless the browser still presents the
   session that asked, upstream granted `claims:write`, and the new token
   names the same `agent_id` as the session's (the ruling's author). It
   revokes the step-up's refresh token at once and keeps only its access
   token, as a write grant **beside** the read pair, with a fresh CSRF token.
   Write authority therefore lasts one access token (1 h upstream), is never
   refreshed, and is revoked at sign-out. A restart makes the Explorer forget
   it (sessions are in memory); the token itself then expires upstream within
   the hour. A session that ends any other way (a refused refresh, a
   sign-in that replaces it, the 30-day limit) has its grant revoked too.
3. With the grant, the form lists the current dossier's options (a radio per
   option key, plus `moot`, the API's literal for "no longer needs a
   decision") and a note (at most 20 000 bytes, checked on the server; the
   browser's `maxlength` counts characters, and the 64 KiB request body cap
   refuses a form far over that).
4. `POST /rulings/item/{id}/rule` checks, in order: the `Origin`, a real
   session (the dev bearer cannot rule), the configured team, a live write
   grant, the CSRF token (constant time), the form, and that the choice is
   one of the item's current options. It then sends
   `POST /api/v1/rulings/docket/{item_id}/ruling` with
   `{group_id, choice, note}` and the grant's own bearer, so the operator is
   the author and the team the owner, and shows the recorded ruling or the
   API's coded refusal (status, `error` and reason). A 401 drops the write
   grant only; the read session is untouched.

The form and its result are sent with `frame-ancestors 'none'` and
`no-store`. `tests/rulings_write.rs` pins which upstream writes are
reachable from the Explorer. Requirements: `EPIGRAPH_EXPLORER_RULINGS_GROUP_ID`
(below), and the operator's own per-user OAuth client must be granted
`claims:write` (the Explorer's client row needs no change; see Operator
setup), and the operator must be registered on the API
(`epigraph-operator register-human-operator`): it refuses a ruling from anyone
else with a 403. Without the variable there is no Rule link and both routes refuse.

### Claim actions: challenge, label, supersede

**Off by default.** `EPIGRAPH_EXPLORER_CLAIM_WRITES=true` turns them on. Off, the
claim page has no links and the pages below answer 403 to everyone. The switch
does not affect the ruling form, which has its own setting.

A claim page links three actions for a signed-in session (not for a guest or
the dev bearer). They use the same step-up grant as a ruling: once granted, a
session may use it for any of them until it expires.

| Page | Upstream call | Who the API lets do it |
|---|---|---|
| `/claim/{id}/challenge` | `POST /api/v1/claims/{id}/challenge` | Anyone, on a public claim; a writer of the owning group on a group claim |
| `/claim/{id}/labels` | `PATCH /api/v1/claims/{id}/labels` | A writer of the owning group |
| `/claim/{id}/supersede` | `POST /api/v1/claims/{id}/supersede` | A writer of the owning group |

The **API decides ownership**, on the person's own token. The Explorer does not
predict it: everyone signed in sees the links, and a person the API refuses
sees its refusal, with the text they typed.

1. `GET` shows the form (or starts the step-up).
2. `POST` checks the `Origin`, the session, the live write grant and the CSRF
   token, then the form, and answers with a page that shows exactly what will
   be sent, who will see and own it, and the account it is sent as. Nothing is
   written yet. The checked write is kept in process memory for 10 minutes
   under a random token, at most 5 per person (then their own oldest goes).
3. **Confirm** reads the claim again and sends that stored write, once. It
   sends nothing if the claim has since been retired, encrypted, reworded or
   hidden from this person, or (supersede) given another truth value. The token
   works only for the session, claim and action it was shown for, and is used
   up even by a refusal, so a second click or an edited request sends nothing.

Control characters other than line breaks and tabs are refused. Characters that
do not show (direction controls, zero-width and tag characters) are allowed, as
some are ordinary writing; the confirmation page lists them by code point.

If the API does not answer (5xx or a timeout), the page says the outcome is
unknown and does not retry. A retired claim takes none of the three actions.
An encrypted claim cannot be superseded from the Explorer.

Every other write stays refused. `upstream::claim_write::ClaimAction` is the
closed list, and `tests/rulings_write.rs` and `tests/claim_write.rs` pin it. The request
bodies in `contract/claim_writes/v1/requests.json` are asserted by the
Explorer's tests and sent to the real API by
`crates/epigraph-api/tests/explorer_claim_writes_http.rs`, which proves the
refusals.

### Atlas nested levels and the fixture preview

Below a theme the Atlas can open onto nested group levels and leaf subgraphs (the
`atlas_level` v1 contract in `contract/atlas_level/v1/`). The page needs one input
that contract does not define: `data-atlas-maps`, the map list (contract
`atlas_maps` v1, `contract/atlas_maps/v1/schema.json`, Rust types in
`src/atlas_maps.rs`). For each map the viewer may pick, first the default, it
gives:
- its `key`, `scope` (`team` or `public`), team `group_id` and picker `label`;
- its own `level_url`, a same-origin prefix ending in `/`;
- each theme it draws, with the theme's name and claim count **on that map** and
  its root level in each hierarchy.

A level is fetched from `<level_url><hierarchy>/<level id>` (`hierarchy` is
`meaning` or `links`) and answered with a v1 level document of that map and
hierarchy, or the contract's not-found body. So every request names the map, the
hierarchy and the level, and the server reads one row. The client knows each
level's hierarchy: a root's from the map entry, a switch names its own, and
children, breadcrumbs and link targets stay in the hierarchy of the level that
lists them.

What the producer and the page must keep (W10, and the nightly builder):
- A route test checks the rendered attribute with
  `tests/common/atlas_maps.rs::check_atlas_maps_attr`, as it checks level bodies
  with `check_level_body`: one URL per map, at most one public map, one map per
  team, unique keys and themes, distinct roots. Which maps a viewer sees is the
  route test's to assert.
- A link target or breadcrumb pointing at a level that awaits (re)naming carries a
  null `name` (those objects have no `needs_naming` flag).
- Search and `#c-` links into a nested theme land on the claim's leaf, cold or
  not. A leaf already fetched answers first; otherwise `atlas.js` asks the
  claim-to-leaf lookup (contract `atlas_claim_leaf` v1,
  `contract/atlas_claim_leaf/v1/schema.json`, checker
  `tests/common/atlas_claim_leaf.rs`): `GET <data-atlas-claim-leaf-url><map
  key>/<hierarchy>/<claim id>` answers which leaf holds a claim the viewer can
  read, and the page fetches that leaf and its breadcrumb chain. The route's one
  not-found answer reads as "not on the map you picked". The request and body
  checks are `lookupClaimLeaf` and `claimLeafProblem` in
  `static/atlas_nested.js`.

With a map list, the picked map sets each theme's name and count, and a theme the
map does not draw shows "Not on this map" and opens onto nothing. Theme and region
positions, region names and the links between themes stay on the viewer's own
layout. The drawing rules live in
`static/atlas_nested.js`. They are pure functions, tested with
`node --test js-tests/atlas_nested.test.cjs` (no dependencies).

**The real routes (backlog W10).** `/atlas` asks the kernel which maps the viewer
can see (`GET /api/v1/atlas/maps`, then each map's themes and roots) and renders
them as `data-atlas-maps`: team maps first, then the public map, each keyed
`team-<32 hex>` or `public`, with `level_url` `/bff/atlas/maps/<key>/`. When the
kernel lists no map, or the calls fail, the attribute is left out and the regions
and themes behave exactly as before. The whole map list runs under one budget, a
third of `EPIGRAPH_EXPLORER_UPSTREAM_TIMEOUT_MS` capped at 3 s (2.67 s at the default), so a
slow or hung API delays the page by that much at most; past it the page renders
without the list and logs a warning with the elapsed time. The level route
`/bff/atlas/maps/{key}/{hierarchy}/{id}` passes the kernel's answer through (the
kernel filters each leaf for the viewer's own session) and:
- compresses it, gzip or br as the client accepts: the reverse proxy does not, and
  the 150 KB level budget is gzip bytes;
- answers `Cache-Control: private, no-cache`, `Vary: Cookie` and a weak ETag
  `W/"<run id>.<level id>.<digest of the bytes served>"`, and a matching
  `If-None-Match` gets a 304 only after the kernel has answered 200 for this
  viewer;
- answers the contract's `bff_not_found` body for an absent, unreadable or
  forbidden level and for a key, hierarchy or id that names nothing.

**Fixture preview.** To try the nested levels with no API and no database:

```sh
# from services/explorer; the one argument is the port (always 127.0.0.1)
cargo run --release --locked -- --atlas-fixture-preview 8097
# or, with a built binary
epigraph-explorer --atlas-fixture-preview 8097
```

Then open `http://127.0.0.1:8097/atlas/preview`. On a remote host, forward the port
first: `ssh -L 8097:127.0.0.1:8097 <host>`. Never give it a port a reverse proxy
forwards: loopback keeps it off the network, not out of a proxy.

What it serves:
- The synthetic preview set in `contract/atlas_level/v1/preview/`: two maps, three
  theme trees per hierarchy, and one 100-node leaf.
- The contract fixtures, under their own map and hierarchy.
- All of it compiled into the binary and served byte for byte.

Its guards:
- **Off by default.** Only the command-line flag turns it on; no environment variable
  does.
- **Loopback only.** It refuses any address that is not an IP-literal loopback (a bare
  port means `127.0.0.1:<port>`, and `[::1]:<port>` also works). `0.0.0.0`, LAN
  addresses and host names are refused, with exit code 2, and `serve` checks again
  before it binds.
- **No real routes.** It mounts only `/atlas/preview`,
  `/bff/atlas/preview/maps/{map}/{hierarchy}/{id}`, `/health` and `/static/*`. A
  level asked for under another map or hierarchy is not found, as on the real
  route. No page or BFF route that calls the API exists in it, and
  its API URL is a dead loopback port.
- **Clearly marked.** It logs a warning at start, the page carries a banner, and every
  response carries `x-atlas-preview: synthetic-fixtures`.

To regenerate the preview set after changing the generator
(`crates/epigraph-atlas-contract/src/preview.rs`), run
`ATLAS_CONTRACT_BLESS=1 cargo test -p epigraph-atlas-contract _are_current` from the
repository root.

## Configuration

All configuration comes from environment variables, read once at startup
(`src/config.rs`). The Explorer reads no config file. An empty or
whitespace-only value counts as unset. The one exception is
`EPIGRAPH_EXPLORER_FRAME_ANCESTORS`, described in the table. Invalid
configuration makes the process print the problem to stderr and exit with
code **2**.

| Variable | Default | Notes |
|---|---|---|
| `EPIGRAPH_EXPLORER_PUBLIC_BASE_URL` | **required** | The absolute public URL including the base path, e.g. `https://explorer.example.com` on a dedicated origin (recommended — see Operator setup §5), or `https://api.example.com/explorer` on a shared one. A **root** base path with `Secure` cookies is what earns the `__Host-` cookie prefix. Every link, redirect, `og:url` and cookie `Path`, and the OAuth `redirect_uri` (`{this}/auth/callback`), are built from it. It must be `http(s)`. It may not contain a query, a fragment or credentials. Path segments are limited to letters, digits and `-` `_` `.` `~`. A trailing `/` is ignored. Its **first** segment may not be one of the Explorer's own top-level routes (`agent`, `atlas`, `auth`, `bff`, `claim`, `community`, `evidence`, `frame`, `health`, `neighborhood`, `search`, `static`, `theme`): the routes are mounted both under the base path and at the root, so such a base path would make two handlers claim the same URL. The process refuses to start (exit 2) and names the offending segment. |
| `EPIGRAPH_API_URL` | `http://127.0.0.1:8080` | The `epigraph-api` origin, called server to server. This is the repo-standard variable name. |
| `EPIGRAPH_EXPLORER_PORT` | `8096` | Port to bind, always on `127.0.0.1`. Must be 1–65535. |
| `EPIGRAPH_OAUTH_BASE_URL` | same as `EPIGRAPH_API_URL` | The **browser-facing** origin of the API's OAuth server, and only that: the browser is sent to `{this}/oauth/authorize`. In production it is the API's public origin (e.g. `https://api.example.com`), never loopback. The Explorer itself never calls this origin — the server-to-server `/oauth/token` and `/oauth/revoke` calls go to `EPIGRAPH_API_URL` (the same process, over loopback), which keeps the authorization code, the refresh token and the client id off the public edge. |
| `EPIGRAPH_EXPLORER_CLIENT_ID` | unset | The `client_id` of the pre-registered OAuth client (see Operator setup). If it is unset, sign-in is disabled and a warning is logged at startup. Whitespace is rejected. |
| `EPIGRAPH_EXPLORER_FRAME_ANCESTORS` | `https://www.notion.so https://*.notion.so https://*.notion.site` | The CSP `frame-ancestors` source list, space-separated. `;`, `,`, control characters and non-ASCII are rejected. Setting it **explicitly empty** means `'none'` (no framing at all). |
| `EPIGRAPH_EXPLORER_UPSTREAM_CONCURRENCY` | `6` | Size of the global semaphore on upstream calls, clamped to 1–8. The API's database pool has 10 connections, shared with every other client. A clamped value is logged. |
| `EPIGRAPH_EXPLORER_UPSTREAM_TIMEOUT_MS` | `8000` | Timeout for each upstream call, clamped to 250–60000. The time spent waiting for the semaphore counts against it. |
| `EPIGRAPH_EXPLORER_INSECURE_COOKIES` | `false` | Drops `Secure` from the first-party session cookie. **Only for plain-http local development.** Logged as a warning. |
| `EPIGRAPH_EXPLORER_DEV_BEARER` | unset | **Development only.** A bearer token used for every request that has no session. The process refuses to start with it unless the host of `EPIGRAPH_EXPLORER_PUBLIC_BASE_URL` is exactly `localhost` or `127.0.0.1`, and **each request** must earn it as well: its own `Host` must be a loopback name (`localhost`, an IPv4 loopback address or `[::1]`, any port, or no `Host` at all) and it must carry neither `X-Forwarded-For` nor `Forwarded`. A request that fails either check is simply anonymous — pages and `/health` still answer. Logged as a warning and redacted from logs. It must be a token minted by the **current** `/oauth/token`, because the API rejects a token that carries no `agent_id`; there is no refresh on this path, so it dies at its TTL (see Local development). |
| `EPIGRAPH_EXPLORER_RULINGS_GROUP_ID` | unset | The UUID of the TEAM group that owns every ruling recorded from the Explorer (the ruling route's required `group_id`; the API keeps no team configuration). Unset: no ruling form. Must be a UUID. |
| `EPIGRAPH_EXPLORER_CLAIM_WRITES` | `false` | Turns on the claim actions (challenge, label, supersede; see Claim actions). Off: no links on the claim page, and their pages answer 403. |
| `RUST_LOG` | `info` | A `tracing-subscriber` filter, e.g. `info,epigraph_explorer=debug`. |

Fixed limits, which are not configurable:

- request bodies are capped at 64 KiB and upstream bodies at 8 MiB;
- the API may not redirect the Explorer (redirects are refused, so a bearer
  is never replayed to another host);
- `max_degree` is at most 80 (default 40), provenance depth 1–8, and a search
  page at most 50 results;
- a session lasts at most 30 days, the lifetime of an upstream refresh token,
  and one whose embed sign-in is never finished about a minute or two;
- a sign-out waits at most 2 s for the API to revoke the session's tokens.

Here is an example environment file for production (`/etc/epigraph/explorer.env`):

```sh
EPIGRAPH_EXPLORER_PUBLIC_BASE_URL=https://explorer.example.com
EPIGRAPH_API_URL=http://127.0.0.1:8080
EPIGRAPH_OAUTH_BASE_URL=https://api.example.com
EPIGRAPH_EXPLORER_CLIENT_ID=epigraph_explorer
# RUST_LOG=info
```

Use only RFC 2606 names (`example.com`) in anything committed. Real hosts
belong in the environment on the deploy host, never in the repository.

## Local development

You need `epigraph-api` running on `127.0.0.1:8080` against a **development**
database (never the live `epigraph` one).

```sh
cd services/explorer

# Run the Explorer at the root of localhost, over plain http.
EPIGRAPH_EXPLORER_PUBLIC_BASE_URL=http://localhost:8096 \
EPIGRAPH_EXPLORER_INSECURE_COOKIES=true \
cargo run
# → open http://localhost:8096/
```

To exercise the base path the way Caddy serves it, set
`EPIGRAPH_EXPLORER_PUBLIC_BASE_URL=http://localhost:8096/explorer` and open
`http://localhost:8096/explorer/`.

**Without Google sign-in (`EPIGRAPH_EXPLORER_DEV_BEARER`).** Local sign-in
through the API needs real Google credentials, a `providers.toml`, and a
registered redirect. For most UI work it is easier to give the Explorer a
fixed token. The Explorer then treats every visitor as signed in with that
token.

```sh
# Once per dev DB: create the canonical service clients (prints each secret once).
cargo run --bin bootstrap_clients -- \
    --legal-entity-name "Dev" --legal-contact-email "dev@example.com"
# Mint a read-only access token (a service token lives 1 hour; the Explorer
# never refreshes a dev bearer).
curl -s -X POST http://127.0.0.1:8080/oauth/token \
    -d grant_type=client_credentials -d client_id=epigraph-ro -d client_secret=<secret>

EPIGRAPH_EXPLORER_PUBLIC_BASE_URL=http://localhost:8096 \
EPIGRAPH_EXPLORER_INSECURE_COOKIES=true \
EPIGRAPH_EXPLORER_DEV_BEARER=<access_token> \
cargo run
```

Run `bootstrap_clients` from the repo root with `DATABASE_URL` pointing at the
dev database. This is the only place a service-style token touches the
Explorer, and the startup check keeps it on localhost.

**The dev bearer has no refresh, and it must carry a principal.** A
`RequestAuth::DevBearer` is deliberately excluded from the refresh-and-retry
path (`src/upstream/mod.rs`), so there is no recovery when the API rejects it:
every page renders "Sign in to see this." Two ways to land there, and both
look identical from the browser:

- the token expired (1 h for `client_credentials`), or
- the token carries no `agent_id`, so the API's `ViewerExtractor` 401s it with
  *"token carries no agent_id; re-authenticate to obtain a token bound to a
  principal"*. Every grant on the current `/oauth/token` populates it, so this
  only happens with a token minted before tenancy, or pasted from an old note.

The Explorer logs the API's own reason on each upstream 401
(`upstream_reason=…`), so `RUST_LOG=info` tells the two apart. The fix for
both is the same: mint a fresh token and restart.

**With real sign-in.** Insert an `oauth_clients` row whose `redirect_uris`
contains `http://localhost:8096/auth/callback` into the **dev** database (the
SQL is in Operator setup below). Set `EPIGRAPH_EXPLORER_CLIENT_ID`. The API
needs a Google provider configured, with your email on its allowlist.

**Tests.** Run `cargo test --locked`. The tests stub the API with `wiremock`
and need no database and no network. The repo root's `.cargo/config.toml`
sets `RUST_TEST_THREADS=1`, and cargo applies it here too. Before committing,
run the same gate CI runs:

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --release --locked
```

`scripts/verify.sh` runs these after the kernel checks.

## Operator setup

### 1. Register the Explorer as an OAuth client (SQL)

The Explorer cannot register itself unless the operator lists its origin in
`EPIGRAPH_OAUTH_REDIRECT_ORIGINS`: `POST /oauth/register` otherwise accepts only
the built-in hosted callbacks (`https://claude.ai/`, `https://claude.com/`,
ChatGPT's two exact `https://chatgpt.com/` callbacks and Google Antigravity's
exact `https://antigravity.google/oauth-callback`) and loopback ones on
`http://127.0.0.1`, `http://[::1]` or `http://localhost`
(`crates/epigraph-api/src/oauth/redirect.rs`), and no admin route edits
redirect URIs. An operator inserts the client row directly
into the API's database:

```sql
INSERT INTO oauth_clients
    (client_id, client_name, client_type, allowed_scopes, granted_scopes, status, redirect_uris)
VALUES
    ('epigraph_explorer', 'EpiGraph Explorer', 'human', '{}', '{}', 'active',
     ARRAY['https://explorer.example.com/auth/callback'])
RETURNING id, client_id, client_type, status, redirect_uris;
```

The row has to meet these constraints:

- **`client_id`** must be at most 64 characters (`varchar(64)`) and unique,
  and must not contain `:`. The token endpoint treats a colon as marking an
  external `google:<sub>` client. The value is not secret, because it appears
  in the authorize URL. Put the same value in `EPIGRAPH_EXPLORER_CLIENT_ID`.
- **`client_type`** must be `'human'`. A human client needs no owner and no
  legal entity. **`status`** must be `'active'`, because `/oauth/authorize`
  rejects any other status with `invalid_client`.
- **`redirect_uris`** is compared with a **plain string match**, with no
  normalisation. The entry must equal
  `EPIGRAPH_EXPLORER_PUBLIC_BASE_URL + "/auth/callback"` byte for byte. On a
  dedicated origin that is `https://explorer.example.com/auth/callback`; on a
  shared origin it must include the `/explorer` prefix that Caddy strips.
  There is no trailing slash.
- **No secret.** The Explorer is a public client using PKCE S256, and the
  authorization-code grant never checks a secret.
- **Empty scopes are correct.** The scopes a token carries come from the
  signing-in user's own per-user client (`google:<sub>`), not from this row.
  That holds for the step-up too: a person who should record rulings or use
  the claim actions needs `claims:write` in the `granted_scopes` of their OWN per-user
  client; without it the step-up comes back without `claims:write` and the
  Explorer refuses it ("did not grant this account permission").
- **No `agent_id` column, on purpose.** The token endpoint materialises the
  principal at **mint** time and links it write-once
  (`principal_agent_id` → `AgentRepository::ensure_for_client`;
  `OAuthClientRepository::set_agent_id` guards with `AND agent_id IS NULL`),
  so clients that predate tenancy acquire theirs on their next token. Do not
  add the column to this INSERT.
- **Do not give this row group memberships.** The same rule that decides the
  scopes decides the tenancy principal: a signed-in user's principal is their
  **own** `google:<sub>` client's agent, never `epigraph_explorer`'s. Granting
  this row groups does nothing today, and it is the obvious wrong fix for a
  user who sees an empty result set — the right fix is that user's own group
  membership.

To move the Explorer to a new public URL, update the row:

```sql
UPDATE oauth_clients
   SET redirect_uris = ARRAY['https://explorer.example.com/auth/callback'],
       updated_at = now()
 WHERE client_id = 'epigraph_explorer';
```

On the deploy host the API database is the `epigraph-postgres` container, so
`docker exec -i epigraph-postgres psql -U epigraph -d epigraph` gives you a
shell. Take a `pg_dump` first, as `docs/deploy.md` recommends for any manual
change.

### 2. Allowlist the users (Google)

The API's authorization server signs people in **only through Google**, and
**only emails on the provider allowlist** get through: `allowed_emails` /
`allowed_domains` in the `[[provider]] name = "google"` section of the API's
`providers.toml`. That file is gitignored; the template is
`providers.toml.example`.

- A user who is not on the allowlist gets a `403` JSON page on the API's
  origin at `/oauth/callback`. For embed sign-in, that page appears inside
  the popup, and the Explorer never learns why sign-in stopped.
- The allowlist is checked again when a token is refreshed, so removing an
  email cuts that user off within about an hour. That is the access-token
  lifetime.
- An **empty** allowlist (`allowed_emails` and `allowed_domains` both empty)
  admits **nobody**: `provision_external_user_client` denies every identity,
  on the existing-client branch as well as the new-provision one, unless the
  operator has explicitly set `EPIGRAPH_ALLOW_ALL_IDENTITIES=true` — and
  `build_registry` then refuses to boot at all under a production
  `EPIGRAPH_ENV`. This default is fail-closed and **inverts** what older
  builds did, where an empty allowlist admitted everyone the IdP
  authenticated; that is the behaviour this README used to describe. Populate
  the allowlist before exposing the Explorer — on an empty one nobody can
  sign in.
- Restart `epigraph-api.service` after editing the file.

### 3. The consent page

After Google, the API shows its own consent page, and the user must press
**Allow** on every sign-in (consent is not stored). The page is labelled from
the **class of the session's `redirect_uri`** — validated against the client's
registration at `/oauth/authorize` — and **never** from
`oauth_clients.client_name`, which anyone registering a client picks for
themselves (`render_consent_page` in `crates/epigraph-api/src/oauth/authorize.rs`,
landed as `security(oauth): label the consent page from the redirect class,
never the client's self-declared name`). A hosted `claude.ai` /
`claude.com` redirect reads "Authorize Claude", a hosted ChatGPT callback
"Authorize ChatGPT", Antigravity's callback "Authorize Google Antigravity"; a
loopback redirect reads
"Authorize an application on this computer" and shows that redirect's origin;
anything else reads "Authorize an application". The only
registrant-controlled string on the page is the user's own email. So
`client_name` in the SQL above is for operator bookkeeping and audit rows,
not for what users read.

### 4. Keep `/oauth/*` browser-reachable

Sign-in uses top-level browser navigation to the API itself:

- `GET /oauth/authorize`
- `GET /oauth/callback` (Google redirects there)
- the consent form's `POST /oauth/authorize/consent`

These routes live at the root of the API's own `EPIGRAPH_PUBLIC_BASE_URL`, and
the claude.ai connector already relies on them. Only `/api/v1/*` can stay
hidden behind the Explorer. `EPIGRAPH_OAUTH_BASE_URL` must be that public API
origin.

### 5. Deploy

Build the release binary from `services/explorer`:

```sh
cargo build --release --locked
# → target/release/epigraph-explorer, or $CARGO_TARGET_DIR/release/epigraph-explorer
```

The binary is named `epigraph-explorer`, never `server`. The deploy host
shares one cargo target directory, and the API's binary there is already
`release/server`.

**systemd (recommended).** `epigraph-api` is itself a systemd service on the
host, so the simplest deployment runs the Explorer the same way. Use
[`epigraph-explorer.service.example`](epigraph-explorer.service.example):

```sh
sudo install -m 0755 <target-dir>/release/epigraph-explorer /usr/local/bin/epigraph-explorer
sudo install -m 0644 epigraph-explorer.service.example /etc/systemd/system/epigraph-explorer.service
sudo install -d -m 0755 /etc/epigraph
sudo install -m 0600 /dev/null /etc/epigraph/explorer.env   # fill in from the example above
sudo systemctl daemon-reload && sudo systemctl enable --now epigraph-explorer
```

The unit runs as a `DynamicUser` with a strict sandbox. It is ordered after
the API but does not require it: when the API is down, the Explorer shows
degraded pages and recovers on its own. The unit does not restart on exit
code 2, a configuration error, so check `journalctl -u epigraph-explorer`.

**Docker (alternative).** Use the [`Dockerfile`](Dockerfile): a multi-stage
build ending in `debian:bookworm-slim` with a non-root uid of 10001. The
binary binds loopback only and the API is on host loopback, so the container
**must** use host networking. A bridge network with `-p 8096:8096` cannot
reach it.

```sh
docker build -t epigraph-explorer services/explorer
docker run -d --name epigraph-explorer --network host \
    --env-file /etc/epigraph/explorer.env epigraph-explorer
```

**Caddy — give the Explorer an origin of its own.** Add
[`Caddyfile.snippet`](Caddyfile.snippet) to the VM Caddyfile as a **site
block of its own**, alongside (not inside) the `epigraph-api` block, then
reload Caddy:

```caddy
explorer.example.com {
    reverse_proxy 127.0.0.1:8096
}
```

That block goes with `EPIGRAPH_EXPLORER_PUBLIC_BASE_URL=https://explorer.example.com`
(no path, so the base path is the root) and an `oauth_clients` row whose
`redirect_uris` contains exactly `https://explorer.example.com/auth/callback`.
Do not add `X-Frame-Options` or a second CSP for this site: the Explorer's own
CSP `frame-ancestors` controls framing.

The browser's security boundary is the **origin** (scheme + host + port), not
the path, and every mechanism the Explorer uses to separate itself from other
apps is origin-scoped:

- **Cookies.** `epx_session` is a bearer-equivalent credential and `epx_login`
  binds a sign-in to a browser. A cookie `Path` is *not* a security boundary:
  any page on the origin can set a cookie at any path, so a co-hosted app can
  write both names. On a dedicated https origin the Explorer instead names
  them `__Host-epx_session` and `__Host-epx_login`, which a browser accepts
  only with `Secure`, `Path=/` and no `Domain` — unwritable from another host.
  That naming switches on by itself when the cookies are `Secure` **and** the
  base path is the root, and the process logs which pair is in use at startup.
- **CSP `'self'`** in `default-src`, `script-src`, `connect-src` and
  `form-action` means the origin. On a shared origin the policy admits every
  script, fetch target and form action any co-hosted app serves.
- **The `Origin` check** on `POST /auth/logout` and `POST /auth/redeem`
  compares the public origin, so a co-hosted page passes it.
- **`Referrer-Policy: same-origin`** sends the full URL of an Explorer page,
  which can carry a claim id, to every other app on the origin.
- **The embed handoff** `postMessage`s a single-use sign-in code with
  `targetOrigin` set to the origin, so any page on it can receive the code.
- **localStorage, sessionStorage, IndexedDB** and the service-worker scope
  are all per-origin.

**Do not deploy the Explorer under a wildcard-DNS parent domain that is not
on the [Public Suffix List](https://publicsuffix.org/).** Cookies are not
origin-scoped: under such a parent any sibling host can `Set-Cookie` with
`Domain=<parent>`, and the victim's browser sends it here. The `__Host-`
prefix is the defence, so a layout that forgoes it (a base path, or
`EPIGRAPH_EXPLORER_INSECURE_COOKIES`) under a non-PSL wildcard parent is the
combination to avoid.

**A path on a shared origin is possible but not recommended.** If a second
hostname and certificate are genuinely unavailable, the snippet's last
section has `handle_path /explorer* { reverse_proxy 127.0.0.1:8096 }` for the
API's site block, with `EPIGRAPH_EXPLORER_PUBLIC_BASE_URL` carrying the
`/explorer` prefix (`handle_path` strips it and the Explorer cannot recover
it from the request). The cost, plainly: **every app on that origin is inside
the Explorer's trust boundary.** For each bullet above, a co-hosted
app — including one somebody deploys there later — can do what that bullet
describes: read or overwrite the session and binding cookies, be loaded as
script by the Explorer's own CSP, POST to `/auth/logout` and `/auth/redeem`
past the `Origin` check, and receive the `postMessage` sign-in handoff. A
compromise of any app on the origin is a compromise of every Explorer
session, and `__Host-` cookie names are unavailable because they require
`Path=/`.

### 6. Smoke test

```sh
curl -fsS http://127.0.0.1:8096/health          # {"status":"ok","version":"0.1.0"}
curl -sI https://explorer.example.com/          # 303 → /auth/login?return_to=…
```

Then sign in through the browser and open a claim.

## Security model

- **Bearer forwarding, and no service token.** Every upstream call carries the
  viewer's own access token, and anonymous calls carry none. The API's
  per-viewer visibility filtering is what protects content; the Explorer adds
  no privileges of its own. It never sends a token it knows is stale, because
  the API returns 401 for a present-but-invalid bearer even on the two
  allowlisted routes.
  It refreshes a token 60 s before expiry. After an upstream 401 it refreshes
  and retries once, and a second 401 ends the session. Refresh runs one
  at a time per session, and the rotated refresh token is stored every time.
  A refresh that *fails* ends the session only when upstream refused it
  (`invalid_grant`, a revoked token, no such session). A refresh that could
  not reach `/oauth/token` at all — a restart, a timeout, a 5xx — keeps the
  session and reports the ordinary "API unavailable" failure, so an API
  restart does not sign every user out. The API may have rotated the token
  before its answer was lost, so housekeeping repeats such a refresh once a
  minute until the API answers: a new pair keeps the session, and a refusal
  ends it. A refresh the API clearly refused is not repeated: the session
  lasts as long as the access token it holds.
- **Absence, not blanking.** A row the viewer may not read is **absent** from
  the API's response — omitted from a list, or a 404 that is byte-identical to
  the one a nonexistent id gets. It is never returned blanked as
  `"[REDACTED]"`; the kernel deleted that mechanism (`68b8a8b1`). The Explorer
  follows the same rule, and it is a rule about *this* UI as much as the API:
  there is **no "hidden claim" page**. `/claim/{id}`, `/claim/{id}/graph`,
  `/claim/{id}/history` and `/claim/{id}/provenance` for a claim this viewer
  may not read all render the ordinary not-found page, because a distinct "you
  may not have access" page would rebuild in the UI exactly the existence
  oracle the API removed. Two places where an id could still leak are closed
  here rather than upstream: an edge whose endpoint is not among the nodes the
  response carried is **dropped**, not rendered as a linked "Claim
  <short-id>"; and `/community/{id}` no longer prints the cluster's
  `total_size`, because an API from before backlog 82d84fc9 does not
  viewer-filter it and the difference against the filtered list is then a
  count of what the viewer cannot see.
- **Counts are per-viewer.** `/api/v1/stats` is filtered like every other
  read, so the landing page's numbers are "rows you can see", not the size of
  the corpus, and two signed-in readers get different ones. The page says so.
- **Sign-in** uses the authorization-code flow with mandatory PKCE S256
  against the API's own authorization server, with `scope=claims:read
  groups:read` (`groups:read` lets the response cache key on the viewer's
  group memberships; a token without it bypasses that cache). The
  code lives 60 s upstream and is redeemed immediately. No token ever appears
  in a URL.
- **Session cookie** `epx_session` has `HttpOnly`, `Secure`, `SameSite=Lax`,
  `Path={base path}` and a 30-day `Max-Age`. It holds only a random 256-bit
  session id. The tokens stay server-side in memory.
- **`__Host-` cookie names on a dedicated origin.** When the cookies are
  `Secure` *and* the base path is the root — i.e. the Explorer has an origin
  to itself — the two cookies are named `__Host-epx_session` and
  `__Host-epx_login` and are set with `Path=/` and no `Domain`. A browser
  honours a `__Host-` cookie only in exactly that shape, which is what makes
  it unwritable from anywhere but this origin. With a base path, or with
  `EPIGRAPH_EXPLORER_INSECURE_COOKIES`, the prefix is impossible and the
  plain `epx_session` / `epx_login` names are used instead. Only the
  configured name is ever read, and the process logs which pair is in use at
  startup (a warning when it is the unprefixed one).

  This matters because cookies are not origin-scoped: under a wildcard-DNS
  parent domain that is **not** on the [Public Suffix
  List](https://publicsuffix.org/), any sibling host can `Set-Cookie` with
  `Domain=<parent>` and the victim's browser will send it here. Do not deploy
  the Explorer under such a parent domain.
- **The sign-in binding is always freshly minted.** `GET /auth/login` mints a
  new `epx_login` value and binds the pending login to **that**; it never
  adopts the value the request presented, however well-formed. Adopting one
  is a login-CSRF primitive: a page that can write the cookie plants a
  binding it knows, starts a login in its own browser bound to the same
  value, and hands the victim a callback URL that then passes the binding
  check — the victim ends up signed in as the attacker. The cost is that a
  second tab's `/auth/login` replaces the first tab's binding, so the first
  tab's callback is refused and it has to start again.
- **Logout** is a `POST /auth/logout`, checked against Origin. The session
  stops working at once, its refresh token, read access token and write grant
  are revoked upstream, and only then is it forgotten; a revocation the API did
  not answer is repeated once a minute for up to 24 hours. The browser is
  answered after at most 2 s, and the revocation goes on without it. Every
  other way a session ends (a refused refresh, a second 401, the 30-day limit,
  a sign-in that replaces it, an embed session no browser took up) revokes
  the same tokens. A stopping process tries those still waiting once more, for
  up to 12 s after the signal (the unit's `TimeoutStopSec` is 15), and forgets
  the rest.
- **Headers.** Every response carries:

  ```
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self';
    img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none';
    frame-ancestors <EPIGRAPH_EXPLORER_FRAME_ANCESTORS>
  X-Content-Type-Options: nosniff
  Referrer-Policy: same-origin
  Cache-Control: private, no-store
  ```

  `Cache-Control: private, no-store` is supplied by `security::security_headers`
  for every response whose handler did not choose a value of its own. Every
  page is per-viewer (the API filters each read by the signed-in viewer) and a
  claim page carries claim text verbatim, so none of it may be stored by a
  shared cache, on disk, or replayed from a Back-Forward cache after
  sign-out. `/static/*` keeps its own `public, max-age=…` — static files hold
  no viewer data and the versioned URLs must stay immutable — and the auth
  routes, the error pages and `/bff/*` keep theirs (`no-store`, `no-store`
  and `private, no-cache` / `private, no-store`).

  There are no inline scripts or styles, so no nonces are needed. There is
  deliberately no `X-Frame-Options`, because `frame-ancestors` governs
  framing. askama escapes all output, and upstream text is never marked safe.
  Text is only ever truncated on character boundaries.
- **Notion embed sign-in.** Inside a Notion page the Explorer is a
  third-party iframe, so it cannot see a first-party `SameSite=Lax` cookie.
  Sign-in there works through a popup:
  1. The iframe opens `/auth/login?mode=popup` in a popup, which runs the
     normal OAuth flow first-party.
  2. The popup's callback page `postMessage`s a **single-use, 60-second
     handoff code** to `window.opener`, with `targetOrigin` set to the
     Explorer's own origin.
  3. The iframe `POST`s the code to `/auth/redeem`, which sets the session
     cookie with `SameSite=None; Secure; Partitioned` (CHIPS). That cookie
     lives in the iframe's partitioned jar. A session the iframe already had
     is ended, like the one a page-mode sign-in replaces. The popup leaves its
     own browser session alone, because another tab may be using it.
  4. Housekeeping ends the session if no request presents its cookie within
     90 s of the sign-in or of the redeem: the code was never redeemed, or the
     browser did not keep the cookie.

  The embedding origins must be listed in `EPIGRAPH_EXPLORER_FRAME_ANCESTORS`,
  which defaults to Notion's.
- **Loopback bind.** The process listens on `127.0.0.1` only, so Caddy is the
  only way in.

## Caveats

- **Theme, community and neighbourhood ids are not permalinks.** They are
  regenerated every time clustering re-runs, which an operator triggers.
  When an id has gone stale, its view says "view expired — clustering has
  re-run". The share buttons on those views copy the centre **claim's** URL,
  which is stable. Share claim links, not cluster links.
- **OpenGraph unfurls never contain claim text.** Unfurl bots have no
  session, and there is no anonymous claim read to fall back on: the API's
  public allowlist is exactly `/health`, `/api/v1/openapi.json` and the OAuth
  paths, pinned by a lint (`crates/epigraph-api/tests/public_router_allowlist.rs`).
  An anonymous `/claim/{id}` is therefore a sign-in prompt with a generic card
  ("A claim in EpiGraph"), and it makes **no upstream call at all**. The
  `EPIGRAPH_EXPLORER_PUBLIC_UNFURL` knob that used to switch this is gone: it
  could only ever buy a request that 401s. Setting the variable now does
  nothing. Real previews need a public-share design in the kernel — a signed
  per-claim share token, or an explicit `visibility = 'public'` read on the
  allowlist — and the Explorer will not use a service token to get around
  that.
- **The session store is credential storage.** Sign-in issues a token with
  the scopes the Explorer requested (`claims:read groups:read`) that the
  user is also granted, and a refresh keeps the presented token's scopes,
  narrowed to whatever the user is still granted; it never adds one. Every
  session's read pair is therefore a read-only credential. A step-up adds a
  separate `claims:write` access token (no refresh token) that only the
  ruling form's POST and a confirmed claim action send, for at most its 1 h
  life. The read pair holds a refresh token
  that rotates on use and lasts 30 days. Sessions live **only in process
  memory**: they are never written to disk and never logged (`Debug` output
  redacts them). Treat core dumps and memory access to this process as
  sensitive.
- **Sessions are in memory, so a restart signs everyone out.** They are also
  not shared between processes, so run **one** instance. A second instance
  behind a load balancer would sign users out at random.
- **Every page needs sign-in.** Every API read needs a viewer, so anonymous
  visitors get the sign-in redirect everywhere except `/health`, `/auth/*`,
  `/static/*` and `/claim/{id}`, which answers 200 with a sign-in prompt so
  that a shared link does not unfurl as the login page.
- **Who can sign in** is decided by the API's Google allowlist, not by the
  Explorer (Operator setup §2).
- **A token minted before tenancy carries no `agent_id`,** and the API
  returns 401 for it — deliberately a 401 and not a 403, because the remedy is
  to re-mint it. For a session this is invisible: the Explorer's
  refresh-and-retry-once gets a fresh token, and every grant on the current
  `/oauth/token` populates `agent_id`, so the retry succeeds. Users whose
  refresh *also* fails are asked to sign in again. `EPIGRAPH_EXPLORER_DEV_BEARER`
  has no refresh and does not recover (see Local development).

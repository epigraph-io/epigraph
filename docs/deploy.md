# Deploy runbook

This runbook is for operators who run an EpiGraph instance that other people
use. It covers:

- which processes run, and which database login each one uses;
- a production install from an empty PostgreSQL cluster;
- the configuration each binary reads;
- how migrations are applied;
- how to operate the tenancy, operator-binding and elevation features;
- the deploy order and rollback for each migration that has one.

To try EpiGraph on one machine, use
[`docs/intro/01-quickstart.md`](intro/01-quickstart.md) instead. That is a
single-superuser trial and is deliberately simpler than what follows.

Background for the features named here is in [`docs/tenancy.md`](tenancy.md)
(groups, visibility, operator binding, the custodian role, elevation) and in
[`migrations/README.md`](../migrations/README.md) (the migration ledger). Each
migration's own header is the authoritative record of what it does. This
runbook gives the order in which to do things.

Throughout, `<placeholders>` stand for values from your own deployment. This
runbook does not prescribe your hosts' layout, and no container image for the
kernel ships here. Template systemd units do ship, in
[`deploy/systemd/`](../deploy/systemd/), for most of the maintenance jobs of
step 10 (as `<unit>.example`) and for the Atlas nightly. Their binary path,
service user and environment file are placeholders to replace, and nothing
installs them. Where a refusal message names a unit
(`epigraph-cascade-replay.timer`, `epigraph-jobs-drain.timer`), that is the
installed name of the template; you may install it under another.

## Contents

1. [What runs, and on which database login](#1-what-runs-and-on-which-database-login)
2. [A production install, from an empty cluster](#2-a-production-install-from-an-empty-cluster)
3. [Configuration reference](#3-configuration-reference)
4. [Database migrations](#4-database-migrations)
5. [The maintenance DSN and the maintenance timers](#5-the-maintenance-dsn-and-the-maintenance-timers)
6. [Session settings and connection poolers](#6-session-settings-and-connection-poolers)
7. [The HTTP surface](#7-the-http-surface)
8. [OAuth clients, scopes and refresh tokens](#8-oauth-clients-scopes-and-refresh-tokens)
9. [Operator binding, the custodian role, identities, groups and the operator CLI](#9-operator-binding-the-custodian-role-identities-groups-and-the-operator-cli)
10. [Elevation (migrations 124–132)](#10-elevation-migrations-124132)
11. [Upgrade notes by migration](#11-upgrade-notes-by-migration)
12. [Undo scripts and rollback order](#12-undo-scripts-and-rollback-order)
13. [Legacy one-time procedures](#13-legacy-one-time-procedures)
14. [Troubleshooting](#14-troubleshooting)
15. [Change log](#change-log)

## 1. What runs, and on which database login

| Process | Binary (package) | Database variable | Login it should be | Notes |
|---|---|---|---|---|
| HTTP API | `server` (`epigraph-api`) | `DATABASE_URL` | the API login (`epigraph_api_login`): a member of `epigraph_app` that acts as it (step 4) | Serves requests. **Refuses to start when `MAINTENANCE_DATABASE_URL` is set.** Builds no job pool, no maintenance pool and no job runner. |
| MCP server | `epigraph-mcp-full` (`epigraph-mcp`) | `--database-url` / `DATABASE_URL` | its own login, a member of `epigraph_app`, made like the API login (step 4) | stdio by default. HTTP with `--listen`, which needs `--jwt-secret`. Same refusal on `MAINTENANCE_DATABASE_URL`, on every transport. |
| Migrator | `epigraph-migrate` (`epigraph-api`) | `MIGRATION_DATABASE_URL` (falls back to `DATABASE_URL` with a WARN, shown only when `RUST_LOG` enables `warn`; the default filter shows errors only) | the migration login: the schema owner or a superuser | Applies every embedded migration up to the build's head, then exits. |
| Cascade replay | `replay_deferred_cascades` (`epigraph-cli`) | `MAINTENANCE_DATABASE_URL` (**required**; no fallback) and `DATABASE_URL` (naming the same database) | the maintenance login | Applies the cascades every request process defers. Suggested unit: `epigraph-cascade-replay.timer`. |
| Job drain | `drain_jobs` (`epigraph-api`) | `MAINTENANCE_DATABASE_URL` (**required**) and `DATABASE_URL` (the same database) | the maintenance login | Drains the job queue once per run. Suggested unit: `epigraph-jobs-drain.timer`. Exits 0 drained, 1 a job failed, 5 a privatization plan is stranded in `applying` or `reverting` (reported on every run until aborted and reverted; `docs/tenancy.md`, "A plan stranded in `applying` or `reverting`"), 4 pending jobs no handler claims, 3 out of time (treat 3 as success, and 4 and 5 as failures). On an instance whose embedding provider does not own `claims.embedding` (anything but OpenAI), add `--cancel-pending embedding_generation` to the unit's command line: since migration 375 every new claim enqueues an `embedding_generation` job, which that drain registers no handler for, so without the flag every run exits 4 (see the scheduled-jobs table below). If claims are unsealed on that instance, add `--cancel-pending evidence_embedding_generation` too. |
| Operator CLI | `epigraph-operator` (`epigraph-cli`) | `EPIGRAPH_OPERATOR_MAINTENANCE_DSN` **only** | the maintenance login (some verbs need a superuser; each says so) | Audited administrative acts. No fallback to any other variable. |
| Other CLIs | `bootstrap_clients`, `embed_backfill`, `embedding_audit`, `recompute_claim_belief`, `epigraph-tenancy-backfill`, `unmark_duplicate`, `sweep_semantic_duplicates`, `backfill_evidence_type`, `prune_recall_events` and others (`epigraph-cli`) | `MAINTENANCE_DATABASE_URL`, falling back to `DATABASE_URL` with a WARN | the maintenance login | Some refuse the fallback (see section 5). `decompose_claims --as-agent <id>` runs on the application login. |

The four logins:

| Login | Who creates it | Privileges |
|---|---|---|
| **migration login** | you, before the first migrate | Owns the schema or is a superuser. DDL on every table; creates roles and extensions. Used by `epigraph-migrate` and the undo runbooks. |
| **`epigraph_app`** | migration 060 creates the role `NOLOGIN`, and migration 231 takes `LOGIN` away from one that has it. It is a role you grant, never a login | The request path's DML, which row security is written against. Never SUPERUSER, BYPASSRLS, CREATEROLE or CREATEDB. |
| **API login** (`epigraph_api_login`) | you: a `LOGIN` role that is a member of `epigraph_app`, with `SET role = 'epigraph_app'` as its default (step 4) | Nothing of its own: it inherits `epigraph_app`'s grants, and every session starts as `epigraph_app`, so row security and the API's posture checks see the application role. Give every other request process (each MCP unit) a login of its own made the same way, so each credential can be rotated and traced alone. |
| **maintenance login** | you: a login role that is a member of `epigraph_maintenance` | `epigraph_bypass()` is true on it, so it can do cross-tenant maintenance. It must be a NON-superuser with no CREATE on schema `public`. |
| **`epigraph_bba_guard_owner`** | migration 251 creates the role `NOLOGIN`, a member of no role. **Never grant it to anything** (not even with ADMIN OPTION only), and never give it LOGIN | Owns the three functions of the retracted-BBA grant ledger (`mass_function_purge_grants`) and alone writes it, so no session deletes or un-retracts a retracted BBA without a ledger row naming its login and the row. Audit: `SELECT public.epigraph_bba_guard_owner_faults();` returns `{}` (`epigraph-tenancy-backfill verify` runs it); it names any role that can become it or write the ledger, any non-superuser CREATEROLE role, and anything it holds that it must not. |
| **`epigraph_identity_attestor`** (optional) | migration 161 creates the role `NOLOGIN`; **you** give it `LOGIN` | USAGE on schema `public`, EXECUTE on agent-identity registration (161) and on the role-attachment question `epigraph_role_agent_may_run` (166), nothing else. Needed only if a host registers agent identities (section 9). **Never grant it to another role** (not even with ADMIN OPTION only), and run no non-superuser CREATEROLE role beside it: `SELECT public.epigraph_identity_attestor_faults();` returns `{}` (`epigraph-tenancy-backfill verify` runs it; migration 350). |

Migration 060 also creates `epigraph_seed` (`NOLOGIN`), the fixture escape
hatch of migration 074. Nothing connects as it in production, and no
production login may be GRANTed it: since migration 216 the hatch is taken only
on an explicit grant (a superuser no longer counts by implication), so a
granted service login would have its undeclared writes stamped onto the
memberless seed group instead of refused. Never set
`EPIGRAPH_MIGRATE_GRANT_SEED_TO_SELF` (the test harness's opt-in to that grant)
on a deployed `epigraph-migrate`. Audit: `SELECT r.rolname FROM pg_auth_members
m JOIN pg_roles r ON r.oid = m.member WHERE m.roleid = 'epigraph_seed'::regrole`
must return no rows.

Seven `epigraph-operator` verbs need a SUPERUSER DSN, because their probe
switches the session to the application role: `reown-claims`,
`reown-linked`, `reown-reverse`, `restrict-claims`, `regroup-claims`,
`reown-seed` and `hide-evidence` (its `--apply`). For those runs only, point `EPIGRAPH_OPERATOR_MAINTENANCE_DSN` at
a superuser login (the migration login, if it is one). The standing maintenance login, the one in
`MAINTENANCE_DATABASE_URL` and in every other operator run, stays a
non-superuser.

No migration grants a role LOGIN or carries a password.
`crates/epigraph-db/tests/schema_contract.rs::no_migration_grants_a_role_login`
fails on any migration that does. The repository is public, and credentials
never land in it. Migration 231 asserts that `epigraph_app` is NOLOGIN: on a
cluster where it could log in (an install that followed this runbook before
231, or a role that existed before 060 ran) it takes the login away, and it
refuses, changing nothing, while any session is logged in as `epigraph_app`
(section 11). `crates/epigraph-db/tests/app_role_nologin.rs` covers that
cluster, which CI's empty Postgres never produces.
`schema_contract.rs::tenancy_roles_are_nologin` asserts that `epigraph_app`
is never SUPERUSER, BYPASSRLS, CREATEROLE or CREATEDB, and that
`epigraph_maintenance` and `epigraph_seed` stay NOLOGIN. It still tolerates
LOGIN on `epigraph_app`, so a login armed by hand after 231 is not caught by
it.

## 2. A production install, from an empty cluster

Run the steps in order. Each ends with a check.

### Step 1 — Build every binary from one commit

```bash
git clone https://github.com/epigraph-io/epigraph.git <deploy-checkout>
cd <deploy-checkout>
git rev-parse HEAD                    # record this commit
SQLX_OFFLINE=true cargo build --release --locked \
  -p epigraph-api -p epigraph-mcp -p epigraph-cli
```

Add `--features epigraph-api/tls` to that command if the API terminates TLS
itself (step 8). The build needs Rust 1.88 or newer, `pkg-config` and the
OpenSSL headers; see the quickstart's prerequisites. `rust-toolchain.toml`
makes rustup use the stable toolchain here. Check that `rustc --version`, run in
the checkout, prints no `-nightly`: a nightly build compiles code affected by
RUSTSEC-2026-0620 (`docs/audits/curve25519-dalek-5.md`). Build every binary you
deploy from the same commit. Several deploy orders below depend on it.

**Check:** the newest file in `migrations/` is embedded in the build. See
[Stale binaries from a shared target directory](#stale-binaries-from-a-shared-target-directory).

### Step 2 — Create the database and the migration login

As a PostgreSQL superuser, on PostgreSQL 16 with pgvector 0.8.0 or newer installed
(`epigraph-migrate` refuses an older one after migrating):

```sql
CREATE ROLE <migration_login> LOGIN SUPERUSER PASSWORD '<secret>';  -- or a schema owner; see below
CREATE DATABASE epigraph OWNER <migration_login>;
```

pgvector must be 0.8.0 or newer because the semantic search and recall
queries set `hnsw.iterative_scan`, which that release introduced. Once the
extension exists,
`SELECT extversion FROM pg_extension WHERE extname = 'vector';` shows its
version.

Migration `001` runs `CREATE EXTENSION IF NOT EXISTS` for `pg_trgm`,
`uuid-ossp` and `vector`, all in schema `public`. Migrations 060 and 161 run
`CREATE ROLE`. A superuser migration login does all of this itself, and it is
the configuration CI verifies (`pgvector/pgvector:pg16`, whose
`POSTGRES_USER` is a superuser). With a non-superuser schema owner, a
superuser must first create the three extensions in the database and the
roles `epigraph_app`, `epigraph_maintenance` and `epigraph_seed` (all
`NOLOGIN`, members of nothing). Without CREATEROLE, migrations 060 and 161
only raise a NOTICE ("Cannot CREATE ROLE ...: provision it out of band"),
and 161 then skips the attestor grant (section 9 has the recipe). That path
is not exercised by CI.

On an older pgvector every semantic search fails with SQLSTATE 42602, and
distribution packages often ship 0.6. `epigraph-migrate` applies the
migrations, then refuses (exit 1, no `migrations: ok` marker); the server
refuses to start. To see what you have:

```sql
SELECT extversion FROM pg_extension WHERE extname = 'vector';             -- installed in this database
SELECT default_version FROM pg_available_extensions WHERE name = 'vector'; -- what the server can install
```

If the installed version is older, install pgvector 0.8.0 or newer on the
server, then run `ALTER EXTENSION vector UPDATE;` in the database as its owner
or a superuser, and restart the API.

**Check:** `psql "<migration DSN>" -c 'SELECT 1'` connects.

### Step 3 — Migrate

```bash
MIGRATION_DATABASE_URL='<migration DSN>' ./target/release/epigraph-migrate
```

**Check:** the last stdout line is
`migrations: ok db_head=<n> binary_head=<n> applied=<k>`, with `db_head`
equal to `binary_head`. On a fresh database at a build whose newest
migration is `194_retracted_bba_delete_guard.sql`, the expected line is
`migrations: ok db_head=194 binary_head=194 applied=158`. That is computed
from the 158 files in `migrations/`, not measured. Section 4 describes the
marker and every refusal.

### Step 4 — Create the API's login

Migration 060 created `epigraph_app` NOLOGIN, and it stays NOLOGIN (migration
231 asserts it). The API logs in as a role of its own that is a member of
`epigraph_app`. As a superuser, out of band:

```sql
CREATE ROLE epigraph_api_login LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB
  NOCREATEROLE NOREPLICATION INHERIT PASSWORD '<secret>' IN ROLE epigraph_app;
ALTER ROLE epigraph_api_login SET role = 'epigraph_app';
```

Send a SCRAM verifier computed on the client rather than the plain password
where you can, and keep the statement out of the server log (`SET
log_statement = 'none'` in that session).

The `SET role` default is what arms the row-security posture assertion in the
request units. The assertion is keyed on `current_user = 'epigraph_app'`, and
with that default every session of the login starts as `epigraph_app` (a
pool's `RESET ALL` or `DISCARD ALL` returns to it), while `session_user`
stays `epigraph_api_login`, so `pg_stat_activity` and every `session_user`
audit column name the service. Without the default the login still inherits
`epigraph_app`'s grants, but `current_user` is the login, the assertion is
inert, and the API logs a WARN instead of refusing a bad posture
(`epigraph_api::state::rls_verdict` carries the reasoning). Each MCP unit
gets a login of its own, made the same way.

**Check:** `psql "postgres://epigraph_api_login:<secret>@<host>/epigraph" -c 'SELECT current_user, session_user'` prints `epigraph_app | epigraph_api_login`.

### Step 5 — Create the maintenance login

```sql
CREATE ROLE <maintenance_login> LOGIN PASSWORD '<secret>';   -- NOT superuser; INHERIT is the default
GRANT epigraph_maintenance TO <maintenance_login>;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;                  -- see below
```

`epigraph_maintenance` itself is `NOLOGIN`: it is a role you grant, not a
login. Membership is what makes `epigraph_bypass()` true, and what gives the
login the role's table grants (`SELECT, INSERT, UPDATE` schema-wide from
migration 070, `DELETE` on the job tables from 119, and the others listed in
section 5). PostgreSQL 15 and later give `PUBLIC` no CREATE on `public`. A
cluster upgraded from an older default keeps that grant. The `REVOKE` above
removes it, and `epigraph-tenancy-backfill verify` fails until it is gone.
Section 10 explains why that matters: a maintenance login that can CREATE in
`public` could replace an elevation gate function.

The maintenance login must **not** be the superuser. A superuser passes every
bypass check, and the elevation preconditions refuse it.

**Check:**

```bash
MAINTENANCE_DATABASE_URL='<maintenance DSN>' DATABASE_URL='<application DSN>' \
  ./target/release/epigraph-tenancy-backfill verify
```

It checks the owner and grants of the maintenance-owned definer functions,
the CREATE-on-`public` rule above, and that no row lacks a tenancy
declaration. It must report no ownership, grant or CREATE fault. Exit 0 is
the expected result on a correctly provisioned fresh database, but this
runbook has not measured it. Without `--legacy-owner`, `verify` is the
strict check, which also fails on any world-owned row in the tables it
walks. If it reports only world-owned rows, re-run it with
`--legacy-owner platform`. That form treats world-owned rows of unlinked
authors as the platform corpus and reports them instead of failing on them.

### Step 6 — Create the first OAuth clients

```bash
MAINTENANCE_DATABASE_URL='<maintenance DSN>' DATABASE_URL='<application DSN>' \
  ./target/release/bootstrap_clients \
    --legal-entity-name "<your organisation>" \
    --legal-contact-email "<ops contact>"
```

This creates the service clients `epigraph-admin`, `epigraph-ro` and
`epigraph-wo` and prints each `client_id` and `client_secret` **once**. The
database keeps only a blake3 hash. Store the secrets in your secret store. A
re-run prints `EXISTS:` and rewrites an existing canonical client's
`allowed_scopes` and `granted_scopes` to the canonical set
(`scopes=RECONCILED`). Section 8 says how a scope change reaches clients that
already hold refresh tokens.

**Check:** three `CREATED:` lines on the first run.

### Step 7 — Write `providers.toml`

`providers.toml` declares external identity providers (Google sign-in,
Cloudflare Access). The server reads `./providers.toml` from its working
directory, or the path in `EPIGRAPH_PROVIDERS_CONFIG`, and **refuses to
start without the file**. An empty file is valid and configures no provider.
Start from `providers.toml.example`. Every provider with
`auto_provision = true` needs a populated `allowed_emails` or
`allowed_domains`. Otherwise, while `EPIGRAPH_ENV` is unset (which counts as
production), the server refuses to start. The alternatives are
`EPIGRAPH_ALLOW_ALL_IDENTITIES=true` (any identity the provider authenticates
may provision), or, in development only, `EPIGRAPH_ENV=development` (also
`dev`, `test`, `testing`, `local`, `ci`), which turns the refusal into a
warning. The allowlist is checked again on refresh, so removing an address
stops that client renewing. Every scope in `default_scopes` must exist in
`crates/epigraph-core/src/canonical_scopes.rs`.

### Step 8 — Configure and start the API

The minimum production environment for `server`:

```ini
DATABASE_URL=postgres://epigraph_api_login:<secret>@<host>:5432/epigraph
EPIGRAPH_JWT_SECRET=<at least 32 random bytes>
# EPIGRAPH_JWT_SIGNING_KEY=<64 hex characters>  # Ed25519; see "Token signing keys" below
EPIGRAPH_PUBLIC_BASE_URL=https://<your-host>
EPIGRAPH_PROVIDERS_CONFIG=<path to providers.toml>
# OPENAI_API_KEY=<key>            # semantic search and embedding on write
# EPIGRAPH_METRICS_ADDR=127.0.0.1:9090
# EPIGRAPH_TRUSTED_PROXIES=127.0.0.0/8,::1/128  # the reverse proxy in front of the API
# EPIGRAPH_RATE_LIMIT_RPM=600
```

- **TLS.** Either build with `--features epigraph-api/tls` and set both `EPIGRAPH_TLS_CERT`
  and `EPIGRAPH_TLS_KEY` (PEM paths), or run the API behind a reverse proxy
  that terminates TLS. `EPIGRAPH_PUBLIC_BASE_URL` must be the public origin
  either way. It is used in OAuth discovery documents and consent links, and
  it defaults to `http://localhost:8080`.
- **Rate limiting** is off unless configured: with none of
  `EPIGRAPH_RATE_LIMIT`, `EPIGRAPH_RATE_LIMIT_RPM` and
  `EPIGRAPH_RATE_LIMIT_GLOBAL_RPM` set, the API applies **no** rate limit
  (logged at boot as `rate limiter OFF`); set one, or limit at the reverse
  proxy. The one exception is the guest reads: with `EPIGRAPH_GUEST_READS=on`
  and none of those three variables set, the four `/api/v1/guest/*` routes,
  and no other, are limited at 600 requests a minute per client address
  (keyed as below), logged at boot as `guest routes are rate limited by
  default`. Setting a limit replaces that default with the configured limiter
  on every route; `EPIGRAPH_RATE_LIMIT=off` removes it too, and then the boot
  log warns that the guest reads are UNLIMITED. Once on, the limit is `EPIGRAPH_RATE_LIMIT_RPM` (600 when only
  `EPIGRAPH_RATE_LIMIT=on` or a global limit is given) requests a minute per
  bucket, after a burst of the same size. An
  authenticated request is charged to its principal (the token's agent, else
  its client); an anonymous one (`/oauth/*`, `/.well-known/*`, `/elevate/*`,
  the allowlist without a token) to its client address. The address is the
  TCP peer unless the peer is in `EPIGRAPH_TRUSTED_PROXIES`, in which case it
  is the right-most `X-Forwarded-For` hop that is not itself a trusted proxy.
  **Set `EPIGRAPH_TRUSTED_PROXIES` to the address your reverse proxy connects
  from** (the default, loopback, fits a proxy on the same host). Otherwise
  every client behind the proxy is charged to the proxy's one bucket. The
  proxy must APPEND the client address to `X-Forwarded-For` (Caddy and
  nginx's `$proxy_add_x_forwarded_for` do). Never list an address that
  untrusted clients can connect from: whatever they write in the header is
  then believed. A request to a protected route without a valid token is
  refused 401 before the limiter. A 429 carries `Retry-After`, and one
  refusal per bucket per minute is recorded as a `rate_limit_exceeded` event
  in the in-memory security audit log. Its database copy is best-effort:
  `security_events.agent_id` references `agents`, so a refusal keyed on a
  client address (or on an agentless token's client) is not persisted and
  logs `Failed to persist security event` instead.
- **Per-address rate limiting** (`EPIGRAPH_RATE_LIMIT_ADDRESS_RPM`, off
  unless set) closes the gap the limiter above leaves: it sits inside the
  bearer layer, so the bearer layer's own work (token verification and the
  revocation, admin-scope and delegation reads), the 401s it answers and
  requests to unknown paths (404) are never counted by it. With this variable
  set, EVERY request except `/health` (matched exactly: `/health/...`,
  `/readiness` and `/liveness` are not routes, so they are counted) is first
  charged to its client address (keyed as above, through
  `EPIGRAPH_TRUSTED_PROXIES`), outside authentication and routing, and
  refused 429 past the limit before any token is read. It writes no
  `X-RateLimit-*` headers, does not turn the principal limiter on (nor does
  that limiter turn it on), and `EPIGRAPH_RATE_LIMIT=off` turns it off too.
  Every principal behind one address shares its bucket, so size it for the
  busiest address you serve (an agent host, the reverse proxy when
  `EPIGRAPH_TRUSTED_PROXIES` does not name it), well above
  `EPIGRAPH_RATE_LIMIT_RPM`. The boot log says `per-address rate limiter ON`
  or `OFF`.
- **The production posture** (backlog `67b1ab86`, provisional ruling
  `6bd77743`), a policy: production is to set `EPIGRAPH_RATE_LIMIT_RPM` and
  `EPIGRAPH_RATE_LIMIT_ADDRESS_RPM` from its measured peak request rates with
  about 3x headroom, and to leave `EPIGRAPH_RATE_LIMIT_GLOBAL_RPM` unset (no
  instance-wide ceiling). Revisit a global ceiling only if load data justifies
  it. The values are a deployment's own and are not recorded here.
- **A handler that panics** is answered `500` with the body `Service
  panicked` and the request's `x-request-id`; the panic message is logged at
  ERROR (`Service panicked: ...`) in the request's span and never sent to the
  client. The process keeps serving.
- **Metrics** are served only on the internal listener
  `EPIGRAPH_METRICS_ADDR` (default `127.0.0.1:9090`), never on the
  application port. See section 7.
- **The JWT secret is shared** by the API and every HTTP MCP unit (`--jwt-secret`
  / `EPIGRAPH_JWT_SECRET`): one signs, both verify. To rotate it, restart
  both with the new value. Whoever holds it can mint any kernel token, so a
  federation extension should not; see "Token signing keys".
- **Token signing keys.** With `EPIGRAPH_JWT_SIGNING_KEY` (an Ed25519 seed,
  64 hex characters, e.g. `openssl rand -hex 32`) the API signs every token
  EdDSA and serves the public key at `GET /.well-known/jwks.json` (also
  `jwks_uri` in `/.well-known/oauth-authorization-server`). The HTTP MCP
  units and any extension verify with that document (`--jwt-jwks` /
  `EPIGRAPH_JWT_JWKS` here, `epigraph_auth::JwtConfig::verifier_from_jwks`
  in an extension) and hold nothing that can mint. Beside the key,
  `EPIGRAPH_JWT_SECRET` is only an accept window for HS256 tokens minted
  before the switch; it never signs. A malformed key refuses boot, even
  under `EPIGRAPH_ALLOW_INSECURE_SECRET`. To move an HS256 deployment:
  1. Deploy every verifier able to read a JWKS first (the HTTP MCP units
     with `--jwt-jwks` beside `--jwt-secret`; each extension with its JWKS
     verifier plus the HS256 window), with the JWKS of the key you are about
     to set. `server --print-jwks` prints it: with that key in
     `EPIGRAPH_JWT_SIGNING_KEY` it writes the public JWK Set to stdout as one
     line of JSON and exits, without opening a database or a port. It prints
     no private material, and exits 1 with nothing on stdout when the key is
     unset or malformed.
  2. Set `EPIGRAPH_JWT_SIGNING_KEY` on the API, keeping `EPIGRAPH_JWT_SECRET`
     as the window, and restart it. New tokens are EdDSA.
  3. After the longest access-token lifetime (one hour), remove
     `EPIGRAPH_JWT_SECRET` from the API, every MCP unit and every extension,
     and restart them. Only now can an extension no longer mint a kernel
     token. Rotate the old secret out of every store that held it.

  To rotate the Ed25519 key, first give every verifier a JWKS holding BOTH
  keys (join the two documents' `keys` arrays; a verifier accepts any key
  in its set), then restart the API on the new key, and drop the old key
  from the verifiers an hour later. A verifier holding only the new key
  while the API still signs with the old one refuses every fresh token. The
  API itself verifies only its current key, so tokens it signed with the old
  one stop working on its own routes when it restarts; clients refresh.
  In a systemd `EnvironmentFile`, wrap the JWKS value in single quotes:
  bare double quotes are stripped, and the mangled value then refuses boot.
- **Never set `MAINTENANCE_DATABASE_URL`** in this unit's environment. Watch
  out for a `.env` file in its working directory too: the server loads one if
  it exists.

**Check.** The log contains `rate limiter ON` (with the effective
`per_key_rpm`, `global_rpm` and `trusted_proxies`) when you configured a limit,
`rate limiter OFF` otherwise (with guest reads on, `rate limiter OFF except on
the guest reads` and `guest routes are rate limited by default`), `Session-GUC probe passed`,
`entity_types registry cache loaded`, `Internal metrics listener started`
and `Server listening on 0.0.0.0:<port>`. An operator-binding line is also
logged: `operator binding is NOT ARMED on this database: ...` until you arm it
(section 9). Then:

```bash
curl -s https://<your-host>/health
```

It returns `{"status":"healthy","version":...,"timestamp":...,"belief_modes":{...}}`.
`/health` is anonymous. Everything else needs a token. Get one from
`/oauth/token` with a client from step 6
(`grant_type=client_credentials`; JSON or form-encoded).

### Step 9 — Configure and start the MCP server(s)

stdio, for an agent or an operator's MCP client:

```bash
DATABASE_URL='<application DSN>' \
EPIGRAPH_MCP_AGENT_KEY='<64 hex: a fixed Ed25519 secret key>' \
OPENAI_API_KEY='<key>' \
  ./target/release/epigraph-mcp-full
```

HTTP, for remote MCP clients:

```bash
DATABASE_URL='<application DSN>' EPIGRAPH_JWT_SECRET='<same as the API>' \
EPIGRAPH_PUBLIC_BASE_URL=https://<your-host> \
  ./target/release/epigraph-mcp-full --listen 127.0.0.1:<port> \
    --allowed-host <public MCP host name>
```

- A TCP `--listen` address requires `--jwt-secret`, or `--jwt-jwks`
  (`EPIGRAPH_JWT_JWKS`, the API's `/.well-known/jwks.json`) when the API
  signs EdDSA; see "Token signing keys". A `unix:/abs/path`
  listener may use `--allow-unauthenticated-http` instead, because its file
  permissions are the trust gate; TCP may not.
- An `--allow-unauthenticated-http` listener reads PUBLIC rows only. No
  request on it names a caller, so it acts as a dedicated agent that belongs
  to no group (`mcp-unauthenticated-reader`). Migration 241 creates that
  agent and reserves its public key (no other agent row may take it), and
  the database refuses it every live group membership, on every role: a
  `groups:admin` holder can no longer close the read-only listeners by adding
  it to a group (backlog 37844e1d, 14a38166). Apply the migrations before
  deploying a binary of that change: the listener only looks the agent up,
  and without it every content call is refused. The listener still refuses
  every content call, fail-closed, when the agent holds a membership or is
  the principal of an OAuth client that is not revoked; only a row created
  before migration 241 can (241's header has the query to check one). Revoke
  the membership or client on the maintenance DSN to reopen the listener.
  Its write tools are refused, it records no `OPERATED_BY`
  auth-lineage edge (nobody authenticated), and `recall` audit rows on it are
  dropped (the reader has no personal group to own them). Group reads
  and writes go through a `--jwt-secret` listener. There is no write
  opt-in: `--allow-unauthenticated-writes`, which made the listener act as
  its own signer agent (its callers wrote as that agent and read with its
  groups), was removed (backlog 1646c653), and a unit that still passes it
  refuses to start with a message naming `--jwt-secret`. Remove the flag
  from the unit before deploying a binary of that change.
- The HTTP listener rejects any request whose `Host` (or `Origin`) is outside
  its allowlist. The list always holds `localhost`, `127.0.0.1`, `::1` and
  the `--listen` authority. Behind a reverse proxy that preserves the
  client's `Host`, add the public name with `--allowed-host`
  (`EPIGRAPH_MCP_ALLOWED_HOSTS`, comma-separated). Ports are ignored.
- Give every stdio server a declared identity: `--agent-key` (a random key),
  or the separate-signing-key mode (section 9). `--agent-model` and its prompt
  inputs are refused at startup (backlog bfc2eff8): they derived the signing
  key from public inputs. Without one, every launch
  prints `Generated new agent keypair` and a secret key to stderr, authors as
  a new random agent, and logs that the claim-control tools
  (`supersede_claim`, `mark_duplicate`, `resolve_backlog_item`,
  `update_labels`) refuse on stdio: that agent belongs to no group that owns
  an existing claim.

**Check:** stderr shows `Session-GUC probe passed`, `Database connected` and
`Agent identity ready`, and does not show `Generated new agent keypair`.

### Step 10 — Schedule the maintenance jobs

Nothing in a request process applies cascades or runs jobs. Create these on
the host that holds the maintenance DSN, each with a 0600 environment file
holding `MAINTENANCE_DATABASE_URL` and `DATABASE_URL` (naming the same
database), except the backup status file, the confirmation check and the
orphan screen, whose rows name what theirs hold. The other `epigraph-cli` binaries refuse to start without `DATABASE_URL`
(a `enqueue_job --dry-run` needs none) and also accept it as `--database-url`,
while `drain_jobs` reads it from the environment only. The two theme jobs at
the end of the table are Python scripts from `scripts/`; install their pinned
dependencies from `scripts/requirements.txt` (see `scripts/README.md`). The
scripts that open a database connection have no built-in DSN: they use
`MAINTENANCE_DATABASE_URL`, then `DATABASE_URL`, and refuse to start with
neither.

| Job | Command | Cadence | Notes |
|---|---|---|---|
| Cascade replay | `replay_deferred_cascades --max-failures 20` | every 90 s (the binary's own documentation) | Exit 2 while a cascade is stuck: read the report and `--retire <event id> --reason <text>` it. Also exit 2 while the repair after a publicize or share has waited an hour or more for an open client transaction: the message names its server process id (`pg_stat_activity.pid`); end that transaction, there is nothing to retire. `--report-only` is a read-only staleness check that takes no lock. |
| Job drain | `drain_jobs` | your choice; one run drains until empty or `--max-runtime` (default 50 min) | Exit 0 drained (or `{"locked": true}`), 1 a job failed or the run could not start, 5 a privatization plan is stranded in `applying` or `reverting` with no job to finish it (the report's `stranded_privatization_plans` names each; reported on every run until it is recovered, see `docs/tenancy.md`, "A plan stranded in `applying` or `reverting`"), 4 pending jobs of a type this run has no handler for are waiting (the report's `pending_unregistered` names each type and its count; typically `embedding_generation` on an instance whose embedding provider may not write `claims.embedding`, which wait until a drain that registers the type runs), 3 out of time with work pending. Treat 4 and 5 as failures (do not add either to `SuccessExitStatus=`). On an instance that will never register the type, run `drain_jobs --cancel-pending <TYPE>` (repeatable): that run sets the type's pending jobs `cancelled`, lists them in `cancelled_unregistered`, and refuses (exit 1, nothing written) a type it has a handler for. For `embedding_generation` this is not a one-off clean-up: since migration 375 (the `claims_enqueue_embedding` outbox trigger) every new claim that commits without a vector enqueues one, so an instance whose provider does not own `claims.embedding` (Jina, or the development mock) must pass `--cancel-pending embedding_generation` on EVERY run, in the unit's `ExecStart=`, or every run exits 4. A run with the flag cancels again just before its end-of-run count and does not count the named type, so a claim that commits while it runs does not turn it into exit 4 (that job is cancelled by the next run). Do not add it on an instance whose provider is OpenAI: there the type has a handler, and every run would exit 1. `evidence_embedding_generation`, which an unseal queues once per figure, has a handler under the same condition: such an instance passes `--cancel-pending evidence_embedding_generation` as well if claims are unsealed on it (no backfill fills `evidence.embedding`; `docs/tenancy.md`, "Known gaps in what unseal restores", lists the figures whose job was cancelled, skipped them or gave up, and queues them again). Deploy `drain_jobs` before or with the API that queues it: an older `drain_jobs` leaves these jobs pending and exits 4. Cancelling an `embedding_generation` job leaves its claim's `claims.embedding` NULL; `embed_backfill` refills missing vectors, and needs an OpenAI key. `epigraph-cli reembed` does NOT restore them: it writes `embedding_3072`. While the embedding provider is rate limiting, failing, unreachable or refusing the sign-in, `embedding_generation` jobs stay `pending` without using up their attempts: the run stops claiming that type after three such failures in a row (`paused_provider_unavailable` in the report, with the due jobs left waiting), carries on with the other types and exits 1; a later run embeds the claims once the provider answers. A job older than 7 days does use its attempts, and the run that spends the last one sets it `failed` and lists it in `failures` with an error that starts `given up:`; `embed_backfill` then restores that claim's vector. |
| Belief recompute queue drain | `recompute_claim_belief --from-queue --limit 20000 --disk-path <db data volume> --disk-check-cmd <backup check> --snapshot-dir <wave dir>` (`epigraph-cli`) | every 5 min | Recomputes the cached belief of every claim migration 386's triggers queued (a BBA of the claim, or a belief-moving edge into it, was written) before the run started, oldest first, each in one transaction that deletes exactly the queue rows it took (a write committed meanwhile stays queued for the next run); stdout reports `dequeued:` (claims), `rows:` (queue rows deleted), `busy:` (another transaction held the claim; left queued, not a failure) and `gone:` (the claim was deleted), and `vacated:` (claims whose last cache-owning BBA was retracted, which take the explicit vacuous cache; see the `recompute_claim_belief` bullets below). Exit 2 a claim's recompute failed (it stays queued, so every later run fails on it too until it is fixed: read the claim id from the run's stderr, repair its input or recompute it by list, or drop it from the queue on the maintenance login with `DELETE FROM belief_recompute_queue WHERE claim_id = '<id>'`), 3 the belief-mode check refused (the environment file needs `EPIGRAPH_API_URL`) or a wave record could not be written, 4 the disk gate stopped it. `--snapshot-dir` writes one wave file per run with work (`restore_belief_cache --from <file>` undoes it); nothing prunes them. The queue starts empty at migrate: queue known-stale caches by hand (`INSERT INTO belief_recompute_queue (claim_id, reason) SELECT id, 'operator' FROM claims WHERE ...`, maintenance login). A bulk re-tenant or backfill of BBAs or edges queues every claim it touches (one row per claim per statement), and the following runs refold them all. `--dry-run` prints how many claims are queued. The template's backup check is `epigraph-backup-check`, which reads the file the next row keeps. |
| Backup status file | `epigraph-backup-status` (a script in `deploy/systemd/`) | every 15 min, as root | Runs `EPIGRAPH_BACKUP_HEALTH_CMD`, your own command that exits 0 only when the last backup succeeded, the newest backup is younger than a limit you set and WAL archiving works, and writes the verdict and the time (nothing else) to `/var/lib/epigraph-backup-status/status`. Exit 1 when unhealthy, when the command takes longer than `EPIGRAPH_BACKUP_HEALTH_TIMEOUT` seconds (default 300) and when none is set. `epigraph-backup-check` then lets a job whose user cannot run that command refuse to write: it exits 1 when the file is missing, malformed, not root's, unhealthy, or older than `--max-age` (default 2700 seconds; keep it above the timer's interval plus the command's time). A backup that turns bad is therefore seen at the next status run, not at once. |
| Confirmation check | `epigraph-operator verify-confirmations` (`epigraph-cli`) | hourly | Re-verifies every stored passkey confirmation ("The offline confirmation verifier", section 10). Exit 2 on a finding, on every run until it is dealt with, and 1 when it could not check: treat both as failures. Its environment file holds `EPIGRAPH_OPERATOR_MAINTENANCE_DSN` (the maintenance login), `EPIGRAPH_WEBAUTHN_RP_ID` and `EPIGRAPH_WEBAUTHN_ORIGIN`. Compare those two values with the API's before the first run: a wrong one records a lasting security event for every genuine confirmation. |
| Cross-source matching of recent claims | `epigraph-sweep-lock cross_source_sweep --recent --window 1d --limit 25 --max-model-calls 50 --rate-limit-wait-mins 5 --calibration <file> --apply` (a script in `deploy/systemd/`; `epigraph-cli`, built with `--features genai`) | 5 min after the last run ended | Matches each claim written in the last day once it is embedded, and writes `CORROBORATES` and `contradicts` edges for the pairs the LLM verifier approves, without review. Needs an LLM credential (`CLAUDE_CODE_OAUTH_TOKEN` or `ANTHROPIC_API_KEY`) and, for the probes that look for contradicting claims, `OPENAI_API_KEY`; both providers are paid and are sent claim text. `--calibration` names the file whose `[matcher]` table sets the thresholds; the template takes it from `CALIBRATION_PATH` in the environment file, and a file that is missing or does not parse, or none named, fails the run. The script runs the sweep under one shared lock, `/var/lib/epigraph-sweep/lock`: a run that finds it held prints that it was skipped and exits 0. Any other scheduled `cross_source_sweep` must run through the same script and name the same calibration file. A failed run leaves its claims due. Exit 0 done, 1 failed, 3 done with something to report, 4 rate limited, the next run goes on (see "What a sweep does" below). Do not schedule it with `--dry-run`: a dry run marks the claims scanned, and an applying sweep then passes over them for seven days (`--count-only` marks nothing). |
| Corroboration-orphan screen | `epigraph-hallucination-orphans` (a script in `deploy/systemd/`), which runs `epigraph-operator hallucination-screen orphans` | weekly | Writes `orphans-<date>.json`, the confident claims nothing corroborates, to `EPIGRAPH_SCREEN_OUTPUT_DIR` (the template: `/var/lib/epigraph-hallucination-screen`), which must exist and be closed to group and others. `EPIGRAPH_SCREEN_VIEWER` is the agent whose read scope applies: the report quotes the private claims that agent may read. Reads only. Its environment file holds `EPIGRAPH_OPERATOR_MAINTENANCE_DSN` and `EPIGRAPH_SCREEN_VIEWER`. Two runs on an unchanged corpus write identical bytes, so the date is in the file name and the report's own `run_date` is always `1970-01-01`; an edge whose validity window closes between two runs still changes the report. Nothing prunes the reports. |
| Scheduled job enqueue | `enqueue_job --job '{"ClusterGraph":{"resolution":1.0,"retain_runs":3}}' --unique` (`epigraph-cli`) | your choice (e.g. nightly, before a drain) | Validates the job as an `EpiGraphJob` (an unknown or removed kind, a retired kind with no handler (`TruthPropagation`, `ReputationUpdate`, `WebhookNotification`, `DataCleanup`), a stray field and the privatization kinds are refused, nothing written) and enqueues it through `PostgresJobQueue`, the queue `drain_jobs` runs; never `INSERT INTO jobs` by hand. `MAINTENANCE_DATABASE_URL` is required (no fallback). `--unique` writes nothing when a job of the same type is already pending (report `outcome: already_pending`, exit 0); `--dry-run` validates and connects to nothing; the job may come on stdin. Enqueue only a type `drain_jobs` has a handler for (`cluster_graph`), or every drain exits 4. After the drain has run a `ClusterGraph`, name its neighbourhoods with `scripts/label_themes_llm.py --neighborhoods`. |
| Embedding backfill | `embed_backfill` | as needed | Fills `NULL` claim embeddings and `workflows.goal_embedding`. Needs `OPENAI_API_KEY`. A claim that is due to be sealed is held: not sent, not counted towards `--limit` or as a failure, and reported (`N claims held` on stdout, each claim and the end of its hold on stderr); `--send-held <CLAIM_ID>` sends it all the same. `--space <name>` instead fills a registered local embedding space from a model served on this host's loopback address: claims only, `OPENAI_API_KEY` unused, and exit 1 with nothing written if the local model does not match the space (`docs/architecture/embedding-spaces.md`, "Running a local space"). `--allow-mock` (deterministic mock vectors, for a smoke run) is refused, exit 1 with nothing read or written, unless the database's name ends in `_test` or `EPIGRAPH_ENV=test` is set: a mock vector in a real database is served by recall as a real one and never refilled. |
| Retention | `prune_recall_events` | daily | Prunes `recall_events` and telemetry `events` past `RECALL_EVENTS_RETENTION_DAYS` (default 90; a value below 1 is refused and nothing is deleted). Runs on a NOSUPERUSER maintenance login only from migration 186 on. |
| Atom faithfulness audit | `atom_faithfulness_audit` (`epigraph-cli`) | daily (the default `--window 1d`) | Samples up to `--sample` (default 200) atoms whose paragraph edge was written within the window, asks the NLI service whether each paragraph entails its atom, and prints one `atom_faithfulness_audit:` line with `failure_rate` (also a tracing event on the `epigraph::telemetry` target; `--json <path>` writes every verdict). A dry run unless `--apply`, which labels the unfaithful atoms `atom-unfaithful` and removes a stale label. Needs `NLI_SERVICE_URL` pointing at `services/nli` with the real model (not `NLI_STUB=1`); refuses without it, and exits 1 when every sampled atom errored. Calibrate on dry runs before you add `--apply`: a neutral verdict on every paragraph counts as unsupported, which is also what a paragraph past the model's input limit produces. |
| Theme maintenance | `assign_unthemed_themes --apply` (`epigraph-cli`), then `python3 scripts/maintain_themes.py`, then `recompute_theme_centroids --apply` (`epigraph-cli`) | nightly | Keeps the themes `recall(diverse=true)` samples from current between rebuilds: assigns unthemed claims, reassigns misplaced ones, splits at most three high-variance themes, then recomputes every theme's centroid and count over all its members (maintenance DSN; a dry run without `--apply`; it holds the privatization batch lock, so it exits 1 with nothing written while a privatization batch runs). `maintain_themes.py` works over the HTTP API, not a DSN: it needs `EPIGRAPH_API_URL` and `EPIGRAPH_TOKEN`, a token with `claims:write` and `claims:admin` minted through the token endpoint (the script's docstring shows how), and refuses to start without the token. On a row-secured deployment its first phase can only assign claims the token may write, so run `assign_unthemed_themes --apply` first (maintenance DSN; a dry run without `--apply`). Small in memory: a split clusters at most 5,000 2-D projections. It exits 1, after its report, when any reassignment was refused or failed (`errors` in the report); its other changes are already written. So run `recompute_theme_centroids --apply` whatever it returned, and report its exit code afterwards: do not chain the two with `&&`. `--dry-run` reports without writing. |
| Theme rebuild | `python3 scripts/theme_pipeline.py grow --i-understand-full-rebuild` | on demand, run by an operator (for example monthly, or after a large ingest); not a timer job | The full UMAP rebuild `theme_cluster` used to point at: base clustering, split loop, projection onto `claim_themes`, then labelling. It replaces every theme, so do not put it on a timer. Once `claim_themes` has rows, a run without `--i-understand-full-rebuild` refuses before it clusters anything and exits 1 with nothing written, printing the theme count and the rows it would drop (a first run on an empty `claim_themes` needs no flag). A confirmed run mints new theme ids, and the `ON DELETE CASCADE` foreign keys on `claim_themes` delete every graph neighbourhood, every Atlas layout position and every level of every Atlas map (the public map and each team map) with the old themes; nothing rebuilds them by itself. Run the rebuild steps it prints (stdout `rebuild_next`) straight after, in order: `docs/ops/theme-v2-promotion-runbook.md`, "A projection is a full rebuild". Never store a theme id across a rebuild. Connects on `MAINTENANCE_DATABASE_URL` (an application login under row security clusters only the rows it can see and still exits 0); every statement is bounded at 15 minutes. The label step runs `scripts/label_themes_llm.py --relabel-all`, which calls the `claude` CLI, so the unit's user needs that CLI installed and signed in; when labelling fails the run prints `"status": "label_failed"` and exits 1 with the clustering already committed, and `theme_pipeline.py label` retries just that step. The base assignment alone has taken about 40 minutes; `--from-run-id <run>` resumes the split, projection and label phases on an existing run. Memory: budget about 3 GB. `cluster_claims.py` documents a 620 MB UMAP reducer and a 2.6 GB peak at a 100K batch (this job's default `--batch-size` is 20000), and `refine_clusters.py` fits UMAP on a capped sample; measure the peak on your corpus before you tighten a cgroup limit. Writes the fitted reducer to `data/umap_reducer.pkl` in the checkout. `--dry-run` writes nothing: with `--from-run-id <run>` it lists the clusters the split loop would act on in that run; without it, it only says a fresh run would start with base clustering (base clustering commits a run, so it is not run as a preview). `theme_pipeline.py discover` previews the latest run. |

Template units ship in
[`deploy/systemd/`](../deploy/systemd/): `epigraph-cascade-replay.timer.example`,
`epigraph-jobs-drain.timer.example`, `epigraph-recompute-belief.timer.example`,
`epigraph-backup-status.timer.example`,
`epigraph-verify-confirmations.timer.example`,
`epigraph-cross-source-recent.timer.example`,
`epigraph-hallucination-orphans.timer.example`,
`epigraph-embed-backfill.timer.example`,
`epigraph-prune-recall-events.timer.example` and
`epigraph-atom-faithfulness-audit.timer.example` (shipped as a dry run), each with its
`.service.example`. Each service is a oneshot that runs the binary with the
command and exit-code handling of this table, reads one environment file under
`/etc/epigraph/` (a placeholder, 0600 and owned by root) and runs as a
placeholder service user, except the backup status file's, which runs as root.
Install each without the `.example` suffix (for example as
`/etc/systemd/system/epigraph-cascade-replay.timer`) and replace the
placeholders; the comments in each file say what to change. Installing a timer
does not start it: leave each one disabled until you decide to run that job on
a schedule. The job enqueue and the two theme jobs have no template; schedule
theme maintenance and any job you enqueue the same way.

Five of the services (the belief recompute, the backup status file, the
confirmation check, the recent cross-source matching and the orphan screen)
start `epigraph-maintenance-alert@.service.example` when a run fails. To
install them:

1. Create the service user and group (`epigraph-maintenance` in the templates;
   no login shell, no home folder) and `/etc/epigraph/`, owned by root.
2. Install the alert as
   `/etc/systemd/system/epigraph-maintenance-alert@.service` and put your own
   alert command in it, a file only root may write. The command should send a
   unit's first failure at once, and then at most one alert for that unit every
   6 hours, because a job that keeps failing starts it on every run. The
   confirmation check is the exception: never hold its alerts back. Start one
   instance by hand (`systemctl start epigraph-maintenance-alert@test.service`)
   and confirm the message arrives.
3. Install in `/usr/local/bin/`, mode 0755, owned by root, the binaries the
   units run (`recompute_claim_belief`, `epigraph-operator` and
   `cross_source_sweep`, the last built with `--features genai`) and the
   scripts `epigraph-backup-status.example`, `epigraph-backup-check.example`,
   `epigraph-hallucination-orphans.example` and `epigraph-sweep-lock.example`,
   each without the suffix. For a nightly sweep, also install
   `epigraph-rate-limit-nights.example` (see exit 4 below).
4. Create the lock file every scheduled sweep shares. Only root and members of
   the group can open it, so any other scheduled sweep must run as one of them:

   ```bash
   install -d -o root -g epigraph-maintenance -m 0750 /var/lib/epigraph-sweep
   install -o root -g epigraph-maintenance -m 0640 /dev/null /var/lib/epigraph-sweep/lock
   ```

5. Write the backup health command: a file owned by root, writable by root
   alone and outside `/home`, which the unit cannot see. It must exit 0 only
   when the last backup succeeded, the newest backup is younger than a limit you
   set, and WAL archiving works. Then run it against a backup you know is bad
   and confirm that it exits nonzero. A command that prints a problem and exits
   0 records a healthy backup, and a shell pipeline reports only its last
   command.
6. Write the environment files in `/etc/epigraph/`, mode 0600, owned by root:

   | File | Holds |
   |---|---|
   | `backup-status.env` | `EPIGRAPH_BACKUP_HEALTH_CMD` |
   | `maintenance.env` (the belief recompute) | `MAINTENANCE_DATABASE_URL`, `DATABASE_URL`, `EPIGRAPH_API_URL` and the API's belief-mode variables |
   | `operator.env` (the confirmation check and the orphan screen) | `EPIGRAPH_OPERATOR_MAINTENANCE_DSN`, `EPIGRAPH_WEBAUTHN_RP_ID`, `EPIGRAPH_WEBAUTHN_ORIGIN` and `EPIGRAPH_SCREEN_VIEWER` |
   | `cross-source.env` | `MAINTENANCE_DATABASE_URL`, `DATABASE_URL`, `CALIBRATION_PATH` (a file the service user can read, outside `/home`) and the provider keys |

   Compare the two `EPIGRAPH_WEBAUTHN_*` values with the API's own before
   anything runs.
7. Install the units and run `systemctl daemon-reload`. Then start each service
   once by hand and read its journal, in this order. These are real runs, not
   rehearsals.
   1. `epigraph-backup-status.service`. Then run `epigraph-backup-check` as the
      maintenance user: it must exit 0. Until it does, every belief recompute is
      refused.
   2. `epigraph-recompute-belief.service`, which writes belief caches. Its unit
      names the check with
      `--disk-check-cmd /usr/local/bin/epigraph-backup-check`; keep that in
      your copy.
   3. `epigraph-verify-confirmations.service` and
      `epigraph-hallucination-orphans.service`.
   4. `epigraph-cross-source-recent.service`, which applies: it writes edges for
      up to 25 claims without review and calls paid providers. Preview it first.
      `--count-only` writes no edge and leaves the claims due, and with
      `--no-stance-probe` it calls no provider. Do not preview with `--dry-run`,
      which marks the claims scanned:

      ```bash
      systemd-run --wait --pipe --uid=epigraph-maintenance --gid=epigraph-maintenance -p EnvironmentFile=/etc/epigraph/cross-source.env /usr/local/bin/epigraph-sweep-lock /usr/local/bin/cross_source_sweep --recent --window 1d --limit 25 --calibration <file> --count-only --no-stance-probe
      ```

8. The timers stay disabled until you decide to run each job on a schedule.
   When you do, enable `epigraph-backup-status.timer` before
   `epigraph-recompute-belief.timer`. After a reboot a job may start before the
   database accepts connections: that run fails and alerts, and the next one
   recovers. The belief recompute is refused until the backup status is healthy
   again.

To remove a job, run `systemctl disable --now <unit>.timer`, delete its two unit
files and run `systemctl daemon-reload`. Remove the backup status timer only
after the belief recompute's: without it the recompute is refused once the last
status is 45 minutes old. What the jobs wrote stays: the edges and scan marks
of the sweep, the security events, the orphan reports in
`/var/lib/epigraph-hallucination-screen` and the wave files in
`/var/lib/epigraph-belief-waves` (`restore_belief_cache --from <file>` undoes
one run). Nothing prunes the reports or the wave files, so add a retention.

`replay_deferred_cascades` and `drain_jobs` each take their own session
advisory lock, so an overlapping or hand-started run prints
`{"locked": true}`, exits 0 and does nothing. The belief recompute queue drain takes no
lock: a hand-started run beside the timer's takes different claims (each
claim's queue rows are taken `FOR UPDATE SKIP LOCKED`). `embed_backfill`,
`prune_recall_events`, `atom_faithfulness_audit` and the two theme jobs take no lock;
do not schedule overlapping runs of them. `cross_source_sweep` takes none
itself: run it through `epigraph-sweep-lock`, a run by hand included. Do not let
theme maintenance and a theme rebuild overlap each other (both write `claim_themes`).

A scheduled `cross_source_sweep` run (`epigraph-cli`) should name
`--max-model-calls` itself, in its `ExecStart=` or crontab line, rather than
rely on the binary's default, so that the schedule states how much one run may
do. A run that reaches the cap exits 0, reports `model_call_cap_reached` and
`unasked`, and leaves the seeds it did not finish due for the next run.

What a sweep does when the model gives no usable verdict on a pair:

- **On no pair of the run** (one pair or many): the run exits 1, reports
  `no_usable_verdict: true`, and leaves every seed due. The run also asks the
  model a control question about two fixed pairs (`control_answered`).
  - Answered: the model works, so the declined pairs are noted on their
    `match_candidates` rows. The next run does not ask about them again and
    finishes their seeds. A claim the model always declines therefore fails one
    run, or under a cap of a few calls up to one run per pair, and not every run.
  - Not answered: nothing is noted, no further pair is asked about, and every run
    exits 1 until the model or the prompt works again.
- **On some pairs:** the run exits 0 and notes them (`given_up`). A seed is
  finished when another of its pairs has a verdict; otherwise the next run
  finishes it.
- **A run with stored verdicts to use and nothing usable for the rest** exits 0
  if the control question was answered and the pairs were declined, and 3 if
  calls failed (below).

A call that fails (an HTTP error, or a rate limit on both tries) says nothing
about its pairs. If the control question is answered, the batch is asked
about again in parts, after the other batches, until the failing pair stands
alone. The others get their verdicts, and that pair is listed in `failed_pairs`.
Its seed stays due (when the pair is asked about again is said below). Three failed calls in a row
lead to the control question again, and a run on a model that no longer answers it
stops there. A claim whose calls all fail is found by the same question as a
declined one (below), and its other pairs fail with it.

A failure is counted on the pair's `match_candidates` row when the model is known
to have worked after it. If no verdict followed, the control question is asked once
more at the end of the run, and when it is not answered nothing is counted. After a
counted failure the pair rests for an hour, however often the sweep runs
(`waiting`), so trouble of a few minutes counts once. The third counted failure
**parks** the pair (`parked_pairs`): it rests for seven days (`parked_before`). A
seed is finished at once when another of its pairs has a verdict, otherwise by the
next run. The pair has no verdict and counts as compared nowhere.

A parked pair comes back in one of two ways, and in both only when a sweep takes one
of its claims again:

- **After seven days** it is asked about once more. A verdict ends the matter; one
  more failure parks it for another seven days. `--recent` takes a claim of such a
  pair again, however old the claim is, once it has not been scanned for seven days.
  So does the default sweep, newest claims first.
- **When either claim's text, the model or the prompt changes**, the old failures no
  longer count and it is asked about like a new pair. That change alone makes no
  sweep take the claim: `--recent` takes it only after the seven days above, the
  default sweep when the claim was not scanned for seven days.

There is no command that brings a parked pair back sooner. In `--recent`, claims with
a failed pair come after all others, so they take only the places that new claims
leave under `--limit`.

A run that ended normally exits 3 instead of 0 when somebody should look at it. It
stamped the seeds it finished, and `attention` in its report and a line on stderr
say why:

| `attention` | Meaning |
|---|---|
| `model_stopped` | The control question was not answered (`control_answered: false`): the model stopped part way. |
| `no_new_verdict` | Calls failed and the model gave no verdict on any pair (`verdicts_given: 0`), although stored verdicts or the control question say it works. |
| `pairs_parked` | Pairs were parked in this run. |

One pair whose call always fails makes at most three runs exit nonzero (1 or 3),
the ones that count it, at least an hour apart, and after that one a week. With an alert command that holds a unit's repeats back for six hours
(step 2 above), a timer that runs every few minutes sends one message for the three. Each new claim that matches a claim
whose calls always fail is a new pair and starts its own count. This holds for a
cap of 20 model calls and up; under a lower one a run may end before the failing
pair stands alone. Give a scheduled run at least 20, and more where several such
claims can be due at once.

While the LLM provider rate limits a run, the run waits and asks again: as long as
the provider states, or, when it states nothing, from about 30 seconds up to about
8 minutes, longer each time. It waits `--rate-limit-wait-mins` in all (default 20),
which comes on top of its own time, so set the unit's `TimeoutStartSec=` above the
two together. When the next wait does not fit, the run asks nothing more and ends
normally: its verdicts are stored, the seeds it finished are stamped, no failure is
counted against a pair, and stderr says `rate limited, resume next run`. It then
exits 4 (`rate_limited: true` in the report), or 3 when it also has something of the
table above to report. The next run asks only about the pairs left. A refused login
(HTTP 401) is never waited for and counts as a failed call.

Exit 4 needs nobody unless it repeats. systemd takes it for a failure, unless the
unit has `SuccessExitStatus=4`; a limit that never ends then goes unseen.

For a sweep that runs once a night, `epigraph-rate-limit-nights.example` (a script in
`deploy/systemd/`) makes the unit fail only when exit 4 repeats: it turns exit 4 into 0
on the first two nights and passes it on from the third in a row, every night until a
run ends in another way. Other exit statuses pass unchanged. The unit needs an
`OnFailure=` alert, a folder for the count and no `SuccessExitStatus=4`, and the lock
script comes first, because a run it skips must not start the count again:

```ini
StateDirectory=epigraph-rate-limit-nights
ExecStart=/usr/local/bin/epigraph-sweep-lock /usr/local/bin/epigraph-rate-limit-nights --state-file /var/lib/epigraph-rate-limit-nights/count /usr/local/bin/cross_source_sweep ... --apply
```

Leave `--rate-limit-wait-mins` out there, and in runs by hand: the default wait of 20
minutes is meant for both. The template that runs every few minutes keeps its shorter
wait and does not use this script.

A noted pair is `pending`, never rejected. It shows in the review queue with
`verifier_declined: true`, and cannot be promoted until it has a new verdict (422,
`VERIFIER_DECLINED`): one from before the note does not count. It can be rejected.
A pair shows `verifier_failed: true`, parked or not, when the last call about it or
about one of its claims failed, and is refused the same way (`VERIFIER_FAILED`).
A declined pair is asked about again when either claim's text, the model or the prompt
changes and a sweep takes one of its claims again: the default sweep does, seven days
after the last scan, and `--recent` does not.

After three declined pairs of a claim that has no verdict in the run, the model is
asked about that claim beside a fixed text, a second time if the reply cannot be
used and is not a refusal. If it declines that too, the claim's
other pairs are noted without asking, so such a claim costs about 10 calls however
many candidates it has. Otherwise its other pairs are asked about as usual: what
the model does with one claim settles nothing for its matches.

### Step 11 — Bind writers and arm, when you are ready

A fresh database starts **unarmed**: claims by agents that are not bound to a
human operator are accepted, and every request unit logs that at boot. Before
you invite other people:

- register the human operators and link their agents, then arm operator
  binding (the [operator binding section](#operator-binding-migration-122--deploy-order));
- optionally, bootstrap a custodian (the
  [custodian role section](#the-custodian-role-migration-123--deploy-order-and-rollback));
- optionally, set up passkeys and elevation (section 10).

On a fresh database there is no legacy corpus. The legacy steps of those
sections (the legacy-author tie, the backfill, the re-own) find nothing to do.

## 3. Configuration reference

Variables are read once at startup unless a row says otherwise. On/off
switches do not share one parser:

- `EPIGRAPH_MIGRATE_ON_BOOT` and `EPIGRAPH_MIGRATE_ALLOW_DB_AHEAD`: `1`,
  `true` or `yes`, case-insensitive, surrounding whitespace ignored.
- `EPIGRAPH_ALLOW_INSECURE_SECRET` and `EPIGRAPH_REQUIRE_SIGNATURES`: `1`,
  `true` or `yes`, case-insensitive, whitespace **not** ignored.
- `EPIGRAPH_ALLOW_ALL_IDENTITIES`: exactly `true`.
- `EPIGRAPH_RUN_TOKENS`, `EPIGRAPH_BP_APPLY` and
  `EPIGRAPH_MCP_CONNECTOR_ELEVATION`: `on`, case-insensitive, whitespace
  ignored.
- `EPIGRAPH_MCP_LOG_PAYLOADS`: `1` or `true` (case-insensitive), whitespace
  ignored.
- `EPIGRAPH_WEBAUTHN_ALLOW_SOFTWARE_ATTESTATION` and
  `EPIGRAPH_WEBAUTHN_ALLOW_SYNCED_ANCHORED_PASSKEY`: `1`/`true`/`yes` or
  `0`/`false`/`no`, case-insensitive, whitespace ignored. When passkeys are
  configured, any other value stops the server at boot.

For the others, anything else is off.

### `server` (the HTTP API)

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | — (required) | The application DSN. A missing value panics with `DATABASE_URL must be set when running with db feature`. |
| `MAINTENANCE_DATABASE_URL` | must be unset | Set (and non-blank) → exit 1 before anything else. |
| `EPIGRAPH_JWT_SECRET` | — | HMAC secret for access tokens, at least 32 bytes, not the committed development literal, not blank, with at least 5 different bytes and not one unit shorter than 16 bytes repeated, or the server exits 1 with `FATAL: ...`. Beside `EPIGRAPH_JWT_SIGNING_KEY` it only ACCEPTS HS256 tokens (the migration window) and may be unset. |
| `EPIGRAPH_JWT_SIGNING_KEY` | unset | Ed25519 seed, 64 hex characters. Set → every token is signed EdDSA and the public key is served at `/.well-known/jwks.json`. Malformed → exit 1, even with `EPIGRAPH_ALLOW_INSECURE_SECRET`. See "Token signing keys". |
| `EPIGRAPH_ALLOW_INSECURE_SECRET` | off | `1`/`true`/`yes` skips the JWT secret check. Local development and CI only. |
| `EPIGRAPH_PROVIDERS_CONFIG` | `./providers.toml` | Path to the identity-provider file. Missing → startup panic. |
| `EPIGRAPH_ENV` | unset = production | `development`, `dev`, `test`, `testing`, `local` or `ci` turn the empty-allowlist refusal into a warning. Any other set value (`production`, but also `prod`, `staging` or a typo) also makes the library's default JWT config (`AppState` built by an embedder, not this binary) apply the `FATAL` JWT key check above; with it unset, empty or non-production and no JWT key set, that default holds no key, so such a state signs nothing and rejects every token. |
| `EPIGRAPH_ALLOW_ALL_IDENTITIES` | off | Exactly `true` lets any identity an auto-provisioning provider authenticates provision. |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `EPIGRAPH_REDIRECT_URI` | — | Read because `providers.toml.example`'s Google provider names them (`client_id_env`, `client_secret_env`, `audience_env`, `redirect_uri_env`). Missing while the provider is configured → startup refusal (`env var ... not set`). `EPIGRAPH_REDIRECT_URI` is also read once at startup as the browser OAuth flow's legacy redirect fallback (after the caller's and the provider's; unset → `http://127.0.0.1:1`). |
| `EPIGRAPH_PUBLIC_BASE_URL` | `http://localhost:8080` | The public origin, with no trailing slash. |
| `EPIGRAPH_RESOURCE_METADATA_URL` | `${EPIGRAPH_PUBLIC_BASE_URL}/.well-known/oauth-protected-resource` | Advertised in every 401's `WWW-Authenticate`. A value that is empty, non-ASCII, contains a TAB, is not an absolute `http(s)://` URL, or cannot go in an HTTP header → exit 1. |
| `EPIGRAPH_EXPLORER_BASE_URL` | unset | The Explorer's public address (an absolute `http(s)` URL, a path allowed). Set, a record address (`GET /r/<kind>/<uuid>`) asked for as `text/html` redirects to the Explorer's page for a claim, an agent or an evidence row; unset, record addresses offer JSON only. An unusable value, an empty one included → exit 1. |
| `EPIGRAPH_PORT` | `8080` | The application port. |
| `EPIGRAPH_BIND_ADDR` | `0.0.0.0` | The IP address the application listener binds (for example `127.0.0.1` behind a reverse proxy on the same host, or `::`). An IP address only; the port is `EPIGRAPH_PORT`. Not an IP address → exit 1. |
| `EPIGRAPH_REQUEST_TIMEOUT_SECS` | `300` | Seconds a request may take before the server answers it `408 Request Timeout` and drops the handler. `0` turns the timeout off (warned at boot). The bound covers the time to the response headers, not a streamed body. A timeout that fires after a handler committed answers 408 for a write that happened, so keep it above your slowest legitimate request. Not a whole number → exit 1. |
| `EPIGRAPH_SHUTDOWN_GRACE_SECS` | `30` | After SIGTERM or SIGINT the server stops accepting connections and lets in-flight requests finish for at most this long, then exits 0. Keep it below the unit's `TimeoutStopSec` (systemd's default is 90 s). Not a whole number → exit 1. |
| `EPIGRAPH_MAX_REQUEST_BYTES` | `10485760` (10 MiB) | The request-body limit on authenticated routes; over it the request is answered 413. It also bounds the largest claim that can be sealed (docs/tenancy.md, "Rotation does not re-seal"); a proxy in front must read at least as much. The anonymous routes (`/oauth/*`, `/.well-known/*`, `/health`, `/api/v1/openapi.json`, `/elevate/*`) are held to 64 KiB whatever this says. Not a positive whole number → exit 1. |
| `EPIGRAPH_DB_MAX_CONNECTIONS` | `10` | The most connections the request pool holds open (section 5, "Connection budget"). It also sets how many document ingests `POST /api/v1/ingest/document` and `/ingest/document/spine` run at once: a quarter of it, at least 1 (2 by default), and never two for the same author; one more is refused with 503 and `Retry-After`. Not a positive whole number → exit 1. |
| `EPIGRAPH_DB_STATEMENT_TIMEOUT_MS` | `300000` (5 minutes, the default request timeout) | Each request-pool connection's `statement_timeout`, in milliseconds, set once when the connection opens; a statement running longer is cancelled and fails. Time a statement spends waiting on a lock counts. This is the process's only pool, so the bound applies to everything on it, not only request handlers: the webhook dispatcher, the tenancy gauge and canary sampler, and the boot checks (webhook hydration among them) are cancelled too, and the sampler then only logs a WARN and leaves the gauge stale. `0` leaves the database's own `statement_timeout` in place; any other value, the default included, replaces it, a shorter one set on the role or database too. Keep it above your slowest legitimate query (ingestion, synthesis and belief propagation walk large parts of the graph), and no higher than `EPIGRAPH_REQUEST_TIMEOUT_SECS`, which abandons the request but not its query. A session setting, so it is not reliable behind a transaction-mode pooler (`EPIGRAPH_SESSION_GUC_MODE=transaction`). The drain timer's pool has its own (`EPIGRAPH_JOB_STATEMENT_TIMEOUT_MS`). Not a whole number → exit 1. |
| `EPIGRAPH_METRICS_ADDR` | `127.0.0.1:9090` | The internal `/metrics` listener. A bind failure logs an error, and the API keeps serving without metrics. |
| `EPIGRAPH_RATE_LIMIT` | unset (off unless a limit below is set) | `on` installs the rate limiter even with no limit set (at 600 a minute per bucket); `off` installs none whatever else is set. Off is logged as a warning at boot. Any other value turns it on and is warned about. |
| `EPIGRAPH_RATE_LIMIT_RPM` | unset (no rate limit) | Setting it turns rate limiting on. Requests a minute per bucket: per principal for an authenticated request, per client address (an IPv6 client by its /64) for an anonymous one. Not a positive whole number → exit 1. |
| `EPIGRAPH_RATE_LIMIT_GLOBAL_RPM` | unset (no global limit) | Requests a minute across all buckets; a number turns rate limiting on (at 600 a minute per bucket if `EPIGRAPH_RATE_LIMIT_RPM` is unset). A request refused by its own bucket does not count against it. `off` is the same as unset; any other value that is not a positive whole number → exit 1. Production is to leave it unset (Step 8, "The production posture"). |
| `EPIGRAPH_RATE_LIMIT_ADDRESS_RPM` | unset (no per-address limit) | Requests a minute per client address, counted before authentication and routing, so 401s and unknown-path 404s are limited too (Step 8, "Per-address rate limiting"). Independent of `EPIGRAPH_RATE_LIMIT_RPM`; `EPIGRAPH_RATE_LIMIT=off` turns it off. Not a positive whole number → exit 1. |
| `EPIGRAPH_TRUSTED_PROXIES` | `127.0.0.0/8,::1/128` | Comma-separated addresses or CIDR prefixes whose `X-Forwarded-For` is believed when keying an anonymous request (Step 8, "Rate limiting"); `none` trusts no proxy. It does not turn rate limiting on. An entry that does not parse → exit 1. |
| `EPIGRAPH_TLS_CERT`, `EPIGRAPH_TLS_KEY` | unset | PEM file paths. Both set, in a build with the `tls` feature → HTTPS on the same port. Neither set → plain HTTP. Anything else → exit 1 with `FATAL: HTTPS is misconfigured: ...`: one without the other, a blank or non-Unicode value, a file that cannot be read or does not parse, a key that is not the certificate's, or a build without the feature. Of the chain's later entries only the encoding is checked. An expired certificate is not refused. |
| `EPIGRAPH_SESSION_GUC_MODE` | `session` | `transaction` for a transaction-mode pooler (section 6). Any other value is `session`. |
| `EPIGRAPH_MIGRATE_ON_BOOT` | off | `1`/`true`/`yes` → the server applies migrations at boot, on a short-lived pool on `MIGRATION_DATABASE_URL` (falling back to `DATABASE_URL` with a WARN, as `epigraph-migrate` does), closed before it serves. A migration DSN it cannot reach → exit 1, naming the variable; a failed migration panics. The DDL credential is then in the server's environment for as long as it runs, so the supported path is `epigraph-migrate`. |
| `EPIGRAPH_MIGRATE_ALLOW_DB_AHEAD` | off | The deliberate-rollback opt-in, for any entry point that migrates (section 4). |
| `EPIGRAPH_REQUIRE_SIGNATURES` | off | Enforces Ed25519 payload signatures on `POST /api/v1/submit/packet` only (section 7). |
| `EPIGRAPH_API_SIGNING_KEY_FILE` | unset | A file holding the API's own 32-byte Ed25519 signing key, as 64 hex characters. The API attests the edges its routes write, and the claims that `POST /api/v1/claims`, `/submit/packet`, `/hypothesis` (when the author is the caller), `/conventions` and `/skills/share` insert, and those that a supersede, an `evolve_step`, an `add_step` and a workflow ingest insert, with it. Unset → those edges and claims are written unsigned, logged once. Set but unusable → the server refuses to start. The module doc of `crates/epigraph-api/src/edge_signer.rs` covers rotation. |
| `EPIGRAPH_API_SIGNER_AGENT_ID` | unset | The id (UUID) of the agent the API's signing key must belong to. A key of any other agent, including one that is another server's active `signing` row, refuses the boot with `is not the agent EPIGRAPH_API_SIGNER_AGENT_ID names`; a key no agent has is refused instead of registering a new signer. Not a UUID → the server refuses to start. Blank counts as unset, so an empty line in an environment file turns the check off. Set with no `EPIGRAPH_API_SIGNING_KEY_FILE`, it checks nothing, and a WARNING says it is ignored. Set it once the signer exists (the API logs `signer_id` at boot). Unset, a key that is the active `signing` row of an agent not named `epigraph-api-signer` starts with a WARNING, because the database does not tell the API's own provisioned signer from another server's. Backlog d03c7e78. |
| `EPIGRAPH_API_ALLOW_BORROWED_SIGNER` | unset | Set to exactly `1` to let the API start when `EPIGRAPH_API_SIGNING_KEY_FILE` holds a BORROWED key: one that belongs to an agent other than the one `EPIGRAPH_API_SIGNER_AGENT_ID` names or, with that unset, one that is another agent's public key (the MCP server's, an author's), not a dedicated `epigraph-api-signer` agent's or an active `signing` row's. Unset, or any other value, refuses the boot with `is not the agent EPIGRAPH_API_SIGNER_AGENT_ID names` or `is not a dedicated API signer agent`. Under the override the API signs its edges and claims as that agent and logs a WARNING naming the override. |
| `EPIGRAPH_API_SIGNING_KEY_RECHECK_SECS` | `30` | How often, in seconds, the running server re-checks that the edge verifier still admits its signing key (clamped to 1..=300). A key no longer admitted (revoked, rotated out, window closed), or whose recorded window ends within the stop lead, logs an ERROR and stops the server; a revocation is seen at the next check, so a shorter interval narrows the window in which edges and claims carry a refused signature. Only read with `EPIGRAPH_API_SIGNING_KEY_FILE` set. |
| `EPIGRAPH_WEBHOOK_SECRET_KEY`, `EPIGRAPH_WEBHOOK_SECRET_KEY_ID` | unset (webhooks unavailable) | The AES-256-GCM key that seals every webhook signing secret before it is stored (migration 408), as 32 bytes in standard base64 (`openssl rand -base64 32`), and the name stored beside each ciphertext. Set both or neither. Both unset → the server boots with webhooks unavailable (a WARN at boot): `POST /api/v1/webhooks` answers **503** and no stored subscription is delivered to. One set without the other, a key that is not standard base64 or does not decode to 32 bytes, or a blank key id → the server refuses to start (exit 1, naming the variable, never the value). One key at a time: changing either value, or losing the key, makes every stored subscription undeliverable until it is re-registered. See "Webhook signing secrets at rest". |
| `EPIGRAPH_WEBAUTHN_RP_ID`, `EPIGRAPH_WEBAUTHN_ORIGIN` | unset | The passkey relying party. Both unset → passkeys off, and the ceremonies answer 503. A partial or malformed configuration → exit 1. The RP id is effectively permanent: a passkey registered under one never asserts under another. |
| `EPIGRAPH_WEBAUTHN_AAGUIDS`, `EPIGRAPH_WEBAUTHN_ATTESTATION_CA_FILE` | — | The attestation allowlist (authenticator model UUIDs) and the PEM file of the roots they chain to: `packed` and `tpm` attestation by a listed model. Both or neither; required unless `EPIGRAPH_WEBAUTHN_ANDROID_KEY_CA_FILE` is set. |
| `EPIGRAPH_WEBAUTHN_ANDROID_KEY_CA_FILE` | unset | A PEM file of Android hardware attestation roots. They are trusted for EVERY key they attest, but only in the `android-key` format, for a device-bound (not backup-eligible), user-verified credential whose attestation puts it in a TEE or StrongBox on a device with a locked bootloader and a Verified boot; any other format chaining to them is refused. Usable alone or with the allowlist. Requires `EPIGRAPH_WEBAUTHN_ANDROID_KEY_STATUS_FILE`. An unreadable file, one with no certificate, a certificate that does not parse, or a root also in `EPIGRAPH_WEBAUTHN_ATTESTATION_CA_FILE` → exit 1. Section 10, "Android hardware keys and a synced second passkey". |
| `EPIGRAPH_WEBAUTHN_ANDROID_KEY_STATUS_FILE` | unset | A local copy of Google's attestation status list (the JSON at `https://android.googleapis.com/attestation/status`), refreshed by an operator job; the API never fetches it. REQUIRED with `EPIGRAPH_WEBAUTHN_ANDROID_KEY_CA_FILE` (either without the other → exit 1, as is a file that is unreadable or not a status list). Re-read at every Android enrollment, anchor use and assertion (elevation, admin-act confirmation) by an Android passkey; a listed certificate anywhere in the chain refuses, and a file older than 48 hours (by modification time) refuses every Android enrollment, anchor and assertion. Section 10, as above. |
| `EPIGRAPH_WEBAUTHN_ALLOW_SYNCED_ANCHORED_PASSKEY` | off | On: a person's LATER passkey, enrolled on a confirmed `passkey.register` act, may carry no attestation (a synced passkey, e.g. a password manager's), when the act was confirmed by one of that person's live passkeys that is hardware-attested under the CURRENT configuration, as is every passkey that authorized it. A first passkey is always attested. Such an enrollment takes two ceremonies: the new passkey is held pending until the act's confirming passkey confirms that exact credential. Served on an armed database. Needs migrations 200 and 387. Section 10, as above. |
| `EPIGRAPH_WEBAUTHN_ALLOW_SOFTWARE_ATTESTATION` | off | Tests and development only. Accepts `none` and self attestation. Refused at boot on a database armed for operator binding, and with either setting above (exit 1). |
| `EPIGRAPH_OPERATOR_LINK_ENFORCEMENT` | on | `off` is the emergency valve for operator binding: it relieves `OPL01` only (section 9). |
| `EPIGRAPH_REQUEST_UNIT_RECHECK_SECS` | `30` (1–300) | How often a running request unit re-reads its database posture. |
| `EPIGRAPH_RUN_TOKENS` | `off` | `on` admits delegated run tokens where their delegation is live. Any other value stays off and is warned about. `POST /oauth/introspect` applies the same check: a delegated run token reads `active: false` while the switch is off, once its delegation has ended (operator link retired, delegator's allowance, client or writer membership revoked), or when it carries a scope outside the delegated ceiling, and the endpoint answers 503 when the check cannot be made. |
| `EPIGRAPH_RUN_TOKEN_MODELS` | empty | The LLM models a run token may be minted for, matched against the agent's attested registration (migration 161), never its display properties. Empty refuses every mint. |
| `EPIGRAPH_OAUTH_REDIRECT_ORIGINS` | empty | Extra HTTPS origins on which `/oauth/register` (dynamic client registration) accepts a `redirect_uri`, beside the built-in callbacks: `https://claude.ai/` and `https://claude.com/` (Claude), ChatGPT's exact `https://chatgpt.com/connector_platform_oauth_redirect` and `https://chatgpt.com/connector/oauth/<id>` (one `[A-Za-z0-9_-]` segment, nothing else under `chatgpt.com`), Google Antigravity's exact `https://antigravity.google/oauth-callback` (nothing else under `antigravity.google`), and loopback (`http://127.0.0.1`, `http://[::1]` or `http://localhost`, any port, e.g. the Codex CLI and Claude Code's direct HTTP MCP login). ChatGPT and Antigravity need no entry here; listing `https://chatgpt.com` or `https://antigravity.google` admits every path on that origin, and their built-in callbacks are still named ChatGPT or Google Antigravity on the consent page. An entry added as an interim for either can be removed once a build with its built-in callback is deployed. Comma- or space-separated, each exactly `https://host[:port]`: no path, query, fragment, userinfo or `*`; anything else **refuses the boot**, naming the entry. A redirect must be on a listed origin exactly (same scheme, host and port; any path). The consent page names the origin, not the client's self-chosen name. Removing an origin later does not revoke clients already registered with it: `/oauth/authorize` matches the client's registered `redirect_uris`, so suspend or revoke those clients (`epigraph-operator suspend-client` / `revoke-client`). See `crates/epigraph-api/src/oauth/redirect.rs`. |
| `EPIGRAPH_ASSERTION_V1` | `accept` | Whether an agent's VERSION-1 `client_assertion` (signed over the bare timestamp and nonce, bound to no server) still authenticates. `accept` logs and counts each one (`security_events` `oauth_agent_assertion_v1_accepted`); `refuse` answers `400 invalid_client`. Any other value **refuses the boot**. Version 2 (signed for this server's issuer) is always accepted. See "Agent `client_assertion`" in section 8. |
| `EPIGRAPH_TOKEN_EXCHANGE_AUDIENCES` | empty | The federation extensions (by their `EPIGRAPH_MCP_EXTENSIONS` name) the RFC 8693 token-exchange grant at `/oauth/token` may mint for. Empty refuses every exchange, so a gateway with mounted extensions can call none of them. The kernel's own audience is never accepted here. See `crates/epigraph-api/src/oauth/token_exchange.rs`. |
| `EPIGRAPH_BP_APPLY` | `off` | `on` lets `POST /api/v1/bp/propagate` write results to atom claims. BP apply is retired; compounds are never written. |
| `EPIGRAPH_BP_MAX_CONCURRENT` | `2` | How many `POST /api/v1/bp/propagate` runs may be in flight at once. A run beyond it is refused with 503 rather than queued; `0` refuses every run. A value that is not a non-negative integer, or is above the runtime semaphore's maximum (`usize::MAX >> 3`), is warned about and the default is used. Each request must also name its scope (`claim_ids` and `max_hops`, or `frame_id`). |
| `EPIGRAPH_GUEST_READS` | `off` | `on` serves every `visibility = 'public'` claim, edge and theme count to signed-out callers under `GET /api/v1/guest/*` (`docs/tenancy.md`); off, each answers 404. Any other value stays off and is warned about. With no rate limit configured, the guest routes are limited at 600 a minute per client address (Step 8, "Rate limiting"). |
| `EPIGRAPH_TENANCY_GAUGE_INTERVAL_SECS` | `30` | The tick of the tenancy gauges exported on the metrics listener. |
| `OPENAI_API_KEY`, `JINA_API_KEY`, `EMBEDDING_DIMENSION` | unset, unset, `1536` | The embedding provider. OpenAI first; then Jina, which works only in a build with the `jina` feature; otherwise a mock provider for development (`Embedding service: Mock (development only)`). |
| `CALIBRATION_PATH` | the `calibration.toml` compiled into the binary | An override file. One that does not load is logged as an error, and the compiled-in calibration is served instead. Changes need a restart, and a changed calibration needs a belief recompute after the rollout ([section 11](#every-upgrade-a-calibration-change-needs-a-belief-recompute)). |
| `EPIGRAPH_ATOM_FOLD` (`legacy`\|`aef_standalone`\|`aef`), `EPIGRAPH_COMPOUND_BELIEF` (`legacy`\|`shadow`\|`progressive`\|`strict`), `EPIGRAPH_COMPOUND_WRITE_GUARD` (`warn`\|`refuse`), `EPIGRAPH_CONTRADICT_COMPOUND_GUARD` (`warn`\|`refuse`), `EPIGRAPH_COMPOUND_SOURCE_EDGES` (`frozen`\|`excluded`), `EPIGRAPH_ATOM_CACHE_MODE` (`display`\|`pure`), `EPIGRAPH_INFERENCE` (`off`\|`shadow`\|`on`) | the first value listed for each | The belief modes. Logged at boot (`belief modes read at startup`) and reported in `/health`. An unrecognised value runs the default and logs `belief-mode flag ignored`; one that is not valid Unicode refuses the start. `EPIGRAPH_COMPOUND_WRITE_GUARD` governs the textless BBA writers (MCP `submit_ds_evidence`, `POST /api/v1/frames/:id/evidence`, `POST /api/v1/claims/:id/assess`) on a compound target: `warn` accepts the write (never folded into the compound's cached belief), answers `deprecated_compound_target` and logs a WARN under target `epigraph::compound_write_guard` (writer, claim id, caller) once the write commits, so a request that fails later adds no line; `refuse` refuses it (422 / `invalid_params`, `compound_target`) before anything is written. Read that log before flipping to `refuse`. `EPIGRAPH_CONTRADICT_COMPOUND_GUARD` governs the edge writers (MCP `link_epistemic`, `POST /api/v1/edges`) for a `contradicts` or `refutes` edge onto a claim whose text screens compound and that has no `decomposes_to` children: `warn` writes the edge, answers `partial_contradiction_risk` and logs a WARN under target `epigraph::contradiction_guard` (writer, caller) once the edge commits; `refuse` refuses it (422 / `invalid_params`, `compound_contradiction_target`) before anything is written. `/health` also reports `belief_modes_served`, the mode each flag is actually served in where that can differ from the configured one (`compound_belief`: `progressive` and `strict` are served as `legacy`; `atom_cache_mode` and `inference`, not acted on in this build, are served as `display` and `off`). Every belief mode is compared by the CLI wave bins' mode check, so set a flag in their environment too before flipping it, and deploy the wave bins together with the API when a release adds a flag (a bin refuses a `/health` that reports a flag it does not know, and the reverse). |
| `RUST_LOG` | `info,epigraph_api=debug` | Log filter. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | unset | In an `otel` build, only logged: the OTLP exporter is not initialised by this binary. |

### `epigraph-mcp-full` (the MCP server)

| Flag / variable | Default | Meaning |
|---|---|---|
| `--database-url` / `DATABASE_URL` | — (required) | The application DSN. The variable keeps it out of `argv`. |
| `MAINTENANCE_DATABASE_URL` | must be unset | Set → exit 1, on every transport. |
| `--agent-key` / `EPIGRAPH_MCP_AGENT_KEY` | unset | The signer's Ed25519 secret key, 64 hex characters. |
| `--agent-model` / `EPIGRAPH_AGENT_MODEL`, `--agent-system-prompt` / `EPIGRAPH_AGENT_SYSTEM_PROMPT`, `--agent-system-prompt-hash` / `EPIGRAPH_AGENT_SYSTEM_PROMPT_HASH` | must be unset | Set → exit 1 (backlog bfc2eff8). They derived the signing key as BLAKE3 of public inputs (model and prompt hash), which anyone can recompute. Use the separate-signing-key mode, whose identity the host derives with a secret, or `--agent-key`. |
| `--agent-identity-pubkey` / `EPIGRAPH_AGENT_IDENTITY_PUBKEY` with `EPIGRAPH_AGENT_SIGNING_KEY_FILE` or `EPIGRAPH_AGENT_SIGNING_KEY` (environment only, exactly one) | unset | The separate-signing-key mode: the host registered the identity, and the process signs with a different, active `signing` key of that agent. stdio only. Excludes `--agent-key`. Prefer `EPIGRAPH_AGENT_SIGNING_KEY_FILE`: a path to a regular file (not a symlink) owned by the process's uid, mode 0600 or 0400, holding the 64 hex characters; anything else → exit 1. `EPIGRAPH_AGENT_SIGNING_KEY` puts the key itself in `/proc/<pid>/environ` for the life of the process. Both set → exit 1. |
| `--openai-api-key` / `OPENAI_API_KEY` | unset | Embeddings. Unset → embedding is disabled (`embeddings disabled (no API key)`): claims are stored without vectors and semantic recall over them is unavailable. No mock vectors are generated. |
| `--listen` | stdio | `host:port` or `unix:/abs/path`. |
| `--jwt-secret` / `EPIGRAPH_JWT_SECRET` | — | A TCP `--listen` needs this or `--jwt-jwks`. The same secret as the API, under the same checks. Beside `--jwt-jwks` it is the HS256 accept window. |
| `--jwt-jwks` / `EPIGRAPH_JWT_JWKS` | unset | The API's `/.well-known/jwks.json`, for an API that signs EdDSA: verify-only by public key. A set that is not all Ed25519 keys is a boot error. |
| `--allow-unauthenticated-http` | off | Unix-socket listeners only. The listener is read-only and public-only (a zero-membership reader agent); writes and group reads use `--jwt-secret`. The former `--allow-unauthenticated-writes` opt-in was removed (backlog 1646c653): passing it is a boot error. |
| `--allowed-host` / `EPIGRAPH_MCP_ALLOWED_HOSTS` | — | Extra `Host`/`Origin` names for the HTTP listener. |
| `--read-only` | off | Query tools only. |
| `--operator-id` / `EPIGRAPH_OPERATOR_ID` | unset | Records `signer --OPERATED_BY--> operator` at startup. stdio only, with a declared identity. The link function is maintenance-only, so the startup fails on an application DSN; run `epigraph-operator link` from the host instead (section 9). |
| `--resource-metadata-url` / `EPIGRAPH_RESOURCE_METADATA_URL` | unset | Advertised in the HTTP listener's 401 challenges. Set but empty, non-ASCII, containing a TAB, not an absolute `http(s)://` URL, or not a valid HTTP header value → exit 1 at boot. |
| `EPIGRAPH_PUBLIC_BASE_URL` | unset | The API's public origin. HTTP transport only. `sudo` and `propose_admin_act` refuse without it. |
| `EPIGRAPH_MCP_CONNECTOR_ELEVATION` | off | `on` lets the HTTP transport elevate connector-mode sessions. Leave it unset (section 10). |
| `EPIGRAPH_RUN_TOKENS` | `off` | As for the API. |
| `EPIGRAPH_SESSION_GUC_MODE` | `session` | As for the API. |
| `EPIGRAPH_MCP_DB_STATEMENT_TIMEOUT_MS` | `300000` (5 minutes) | Each pooled connection's `statement_timeout`, in milliseconds, on every transport; a statement running longer is cancelled and its tool call fails. Time spent waiting on a lock counts. This is the process's only pool, so the bound also covers the work tools detach (queued ingests, embedding, audit rows), the boot checks and the periodic re-checks. The operator CLIs, `drain_jobs` and `epigraph-migrate` build their own pools and are not affected. `0` leaves the database's own `statement_timeout` in place; any other value, the default included, replaces it. Not a whole number of milliseconds → exit 1. Not reliable behind a transaction-mode pooler. |
| `EPIGRAPH_MCP_EXTENSIONS` | unset | Federated downstream MCP servers. A malformed value is a boot error, and so are a repeated extension name and a host that is not loopback (`127.0.0.0/8`, `[::1]`, `localhost`): the gateway forwards each caller's bearer token over cleartext http. `localhost` is dialled as `127.0.0.1`, never resolved; an extension listening only on IPv6 must be configured as `[::1]`. Extensions are dialled directly: `HTTP_PROXY` / `ALL_PROXY` in the service's environment are ignored for them, `insecure_remote` ones included. `insecure_remote=1` on an entry accepts a remote host and logs a warning at boot. An extension that exports a kernel tool's name (or another extension's) is a boot error too; set a `prefix=` on it. See `crates/epigraph-mcp/src/federation/config.rs`. **A mounted extension receives every caller's kernel access token verbatim** and can act as that caller on the kernel until the token expires: mount only an extension you operate and would trust with `EPIGRAPH_JWT_SECRET` (one that validates kernel tokens locally already holds it). The replacement, an exchanged extension-audience token, is backlog `c9b82fae`; see the federation section of `CLAUDE.md`. |
| `EPIGRAPH_MCP_DISCOVERY_TOKEN` (or `EPIGRAPH_SERVICE_TOKEN`) | empty | The gateway's service token for federated tool discovery. |
| `EPIGRAPH_MCP_RECONNECT_SECS` | `30` | Period of the federation health timer: an unhealthy extension is re-dialled, a healthy one has its tool list re-read (and is demoted if it no longer answers). |
| `EPIGRAPH_MCP_EXTENSION_CALL_TIMEOUT_SECS` | `300` | Longest a proxied federated `tools/call` may take before the gateway abandons it and answers the caller with a timeout. |
| `EPIGRAPH_MCP_TOKEN_EXCHANGE_URL` | unset | The kernel's absolute `/oauth/token` URL (https, or http to a loopback host; anything else is a boot error). An http URL naming `localhost` is dialled as `127.0.0.1`, never resolved. A loopback URL is dialled directly, whatever proxy the environment names; a remote https URL keeps the environment's proxy settings. Every federated `tools/call` exchanges the caller's bearer there for a token of at most five minutes whose audience is the extension's name, and forwards only that; the caller's own bearer never reaches an extension. Unset with extensions mounted: every federated call is refused (warned at boot). The extension must accept `aud = <its name>`. |
| `EPIGRAPH_MCP_STDIO_DRAIN_SECS` | `120` | stdio, the HTTP listener, and the operator `ingest-document` CLI. After the client disconnects (or, for the CLI, after its walk returns), how long the process waits for work its tools detached (a `queued` document ingest, post-commit embedding) before exiting. On the HTTP listener it bounds the whole stop after SIGTERM or SIGINT, from the signal: the listener stops accepting, gives open requests up to 10 s, ends the MCP sessions still open (which closes a client's open SSE stream), then waits for that work. A connected client's stream therefore holds every restart for about 10 s, during which new connections are refused. Keep the unit's `TimeoutStopSec` above it (plus a few seconds), or systemd kills the process mid-drain. `0` exits at once and abandons that work. |
| `EPIGRAPH_MCP_SIGNING_KEY_RECHECK_SECS` | `30` | How often, in seconds, the running server re-checks that the claim and edge verifiers still admit its signing key (clamped to 1..=300), on every transport. A key no longer admitted (revoked, rotated out, window closed), or whose recorded window ends within 5 s, logs the reason and exits 1 at once, without draining detached work. In the separate-signing-key mode the key is watched from boot (boot already refused an inadmissible one). With `--agent-key` there is no boot check: a key not admitted at startup is logged (WARN, "do not admit this signing key") and the server keeps serving, and the watch stops it only once a key it saw admitted loses admission, so after such a stop a restart on the same key serves again. To rotate, register the new key and restart onto it before retiring the old one, as for the API. |
| `EPIGRAPH_MCP_LOG_PAYLOADS` | off | Lifts the INFO cap on `rmcp` logging, which then writes request and result bodies to the log. Local debugging only. |
| `RUST_LOG` | `epigraph_mcp=info,epigraph_service=info,tenancy=info,mcp.internal_error=error` | Log filter, to stderr. `rmcp*` is capped at INFO regardless. An explicit value should keep `epigraph_service=info`: DS auto-wiring (`epigraph_service::ds_auto`) logs its warnings there. It should also keep `mcp.internal_error=error`: the cause of an error whose reply is redacted is logged there and nowhere else. |
| `CALIBRATION_PATH`, the belief-mode variables | as for the API | |

The MCP server does not read `EPIGRAPH_API_URL`: it talks to the database,
not to the API.

### `epigraph-migrate`

| Flag / variable | Meaning |
|---|---|
| `MIGRATION_DATABASE_URL` | The migration DSN, for `epigraph-migrate` and the server's `EPIGRAPH_MIGRATE_ON_BOOT`. Unset or blank → `DATABASE_URL`, with a WARN, shown only when `RUST_LOG` enables `warn` (for example `RUST_LOG=info`); the default filter shows errors only. |
| `--allow-db-ahead` / `EPIGRAPH_MIGRATE_ALLOW_DB_AHEAD=1` | The deliberate-rollback opt-in (section 4). |

### `drain_jobs` and `replay_deferred_cascades`

| Variable / flag | Binary | Meaning |
|---|---|---|
| `MAINTENANCE_DATABASE_URL` | both | Required. The fallback to `DATABASE_URL` is refused. |
| `DATABASE_URL` | both | Must name the same database: compared by effective database name. A different host or port only WARNs. |
| `EPIGRAPH_JOB_STATEMENT_TIMEOUT_MS` | `drain_jobs` | The drain pool's `statement_timeout`. Default 45 minutes. |
| `--max-runtime <DURATION>` | `drain_jobs` | Seconds, or a number with `s`, `m`/`min` or `h`. Default 50 min. |
| `--limit` (200), `--max-failures`, `--retire <id> --reason <text>`, `--report-only`, `--replayed-by`, `--sweep-withdrawn-edge-bbas --acting-agent <id> --reason <text>` | `replay_deferred_cascades` | See the binary's module doc. |

### `epigraph-operator`

| Variable | Meaning |
|---|---|
| `EPIGRAPH_OPERATOR_MAINTENANCE_DSN` | The only DSN it reads. A login outside `epigraph_maintenance` is refused. Seven verbs need a superuser DSN instead and say so (`reown-claims`, `reown-linked`, `reown-reverse`, `restrict-claims`, `regroup-claims`, `reown-seed`, and `hide-evidence` for its `--apply`). |
| `EPIGRAPH_WEBAUTHN_RP_ID`, `EPIGRAPH_WEBAUTHN_ORIGIN` | Required by `verify-confirmations`: the values the API's ceremonies ran under. |

### Other CLIs and scripts

| Variable | Read by | Meaning |
|---|---|---|
| `MAINTENANCE_DATABASE_URL` | the maintenance CLIs; the database-opening scripts under `scripts/` (`scripts/maintenance_dsn.py`); the WRITES of `scripts/run_assessment_worker.py` | Preferred over `DATABASE_URL`. The fallback WARNs, and some binaries refuse it (section 5). The scripts have no built-in DSN: with neither variable set (and no `--database-url`) they refuse to start ("The Python scripts" below). |
| `DATABASE_ADMIN_URL` | `scripts/run_assessment_worker.py` only | The worker's writing DSN (its `assessment_queue` status updates) when `MAINTENANCE_DATABASE_URL` is unset. The worker reads on `DATABASE_URL` and writes on `MAINTENANCE_DATABASE_URL`, else this; it has no `--database-url` flag and exits at startup unless both its read and its write DSN are set. It used to fall back to a built-in admin DSN, so a worker environment that sets only `DATABASE_URL` must add one of the two before this release. |
| `EPIGRAPH_API` | `decompose_claims` and the belief-mode check in `recompute_betp`, `backfill_factors` and `refresh_truth_mirrors` (read before `EPIGRAPH_API_URL`); `epigraph-privatize` (the only API variable it reads); `scripts/reconcile_backlog_labels.py` (`--base-url` default) | The API's base URL, explicit override. |
| `EPIGRAPH_API_URL` | among them `dekg`, `decompose_claims`, `recompute_betp`, `backfill_factors`, `refresh_truth_mirrors`, `scripts/maintain_themes.py`, `scripts/run_assessment_worker.py` | The API's base URL, for CLIs that call the HTTP API. |
| `EPIGRAPH_TOKEN` | among them `dekg`, `decompose_claims`, `embed_bridge` (not with `--dry-run`), `ingest_literature`, `ingest_git` (when `--token` is not given; the git-ingest reconciler hands its token over this way), `epigraph-privatize`, `scripts/reconcile_backlog_labels.py`, `scripts/cleanup_backlog_labels.py`, `scripts/maintain_themes.py`, `scripts/fuzzy_dedup_claims.py` | A Bearer token. The listed scripts exit when it is unset (`fuzzy_dedup_claims.py` only with `--execute`). |
| `EPIGRAPH_SERVICE_CLIENT_ID`, `EPIGRAPH_SERVICE_SECRET`, `EPIGRAPH_OAUTH_TOKEN_URL` | `decompose_claims`, `scripts/_api_client.py` (section 7) | Mint a token with `client_credentials` instead of passing `EPIGRAPH_TOKEN`. |
| `RECALL_EVENTS_RETENTION_DAYS` | `prune_recall_events` | Retention in days, 1 or more, default 90. A smaller value makes the job exit non-zero and delete nothing. |
| `EPIGRAPH_INGEST_AGENT_KEY` | `ingest_document` (the `--agent-key` flag's variable; conflicts with `--agent-key-file`) | The signing agent's Ed25519 secret key, 64 hex characters. One of the flag, the file or this variable is required: there is no default signer, and the publicly computable `document-ingest-cli` key is refused. Prefer the variable or the file to the flag, whose value every local user can see in the process list. |
| `EPIGRAPH_LOCAL_EMBEDDING_URL` | `embed_backfill --space` (the `--local-embedding-url` flag's variable) | The Text-Embeddings-Inference server that serves the space's model: a loopback IP address, for example `http://127.0.0.1:8080`. Used with `--space` only ([Running a local space](architecture/embedding-spaces.md#running-a-local-space)). |
| `EPIGRAPH_LOCAL_EMBEDDING_WEIGHTS` | `embed_backfill --space` (`--local-embedding-weights`) | The path of the weights file that server loaded. Its SHA-256 must be the space's `weights_hash`, or the run stops. |
| `EPIGRAPH_GROUP_BASE_KEY` | `epigraph-privatize`: `seal` and `unseal` (the `--base-key-hex` flag's variable; for `seal` it conflicts with `--base-key-file`), `reseal` (`--new-base-key-hex`; conflicts with `--new-base-key-file`) | A group base key with the epoch it belongs to, `EPOCH=HEX` (64 hex characters): the key the content is sealed under, and for `reseal` the key to re-seal under. `unseal` takes several, separated by commas. The server never holds it, so every one of them stops without it or the file. A value without its epoch is refused. The `-hex` flags are deprecated on the command line, where they print a warning; the variable is not. |
| `EPIGRAPH_GROUP_OLD_BASE_KEY` | `epigraph-privatize reseal` (`--old-base-key-hex`) | The base keys the content is sealed under now, before the rotations `reseal` moves it off: `EPOCH=HEX`, several separated by commas. Added to those `--old-base-key-file` names. |
| `SCHEMA_DIFF_TARGET_DSN`, `SCHEMA_DIFF_REFERENCE_DSN` | `scripts/schema_diff.py` | The database to check and the one the release's migrations built from empty ([Check the schema, not only the ledger](#check-the-schema-not-only-the-ledger)). Both are required; there is no flag for either. |
| `DECOMPOSE_FIXTURE_PATH` | `decompose_claims --provider fixture` | A JSON file of canned decompositions keyed by claim text, for a deterministic run of the write path without LLM credentials. `--provider fixture` without it is refused; every other provider ignores it. |
| `CALIBRATION_PATH` | `scripts/run_assessment_worker.py` and `scripts/lib/tiered_enrichment.py::auto_tier` | The file whose `[conformal.quantiles]` Tier-1 routing reads; unset, the repository's `calibration.toml`. Unlike the Rust binaries, the scripts have no compiled-in copy to fall back to: a missing file or one without `[conformal.quantiles]` is an error, and the worker exits at startup (also under `--dry-run`). |

### Optional LLM, rerank and NLI integrations

A base install needs none of these. Each one, when set, sends text from the
graph or from a request to a service outside the host, so decide on them one
at a time.

| Variable | Read by | Default | Meaning |
|---|---|---|---|
| `RERANK_API_KEY` | the MCP server, for `recall_with_context` called with `rerank: true` | unset | The key for a cross-encoder rerank service. Unset → the call degrades to plain ANN order with a warning. Set → the query and the candidate claims' content are sent to `RERANK_ENDPOINT`. |
| `RERANK_ENDPOINT`, `RERANK_MODEL` | as above, only when `RERANK_API_KEY` is set | `https://api.cohere.com/v2/rerank`, `rerank-english-v3.0` | The rerank endpoint and the model it is asked for. An endpoint that is set but is not valid Unicode refuses the start; the default is used only when it is unset. |
| `CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_API_KEY` | the built-in Anthropic client (`epigraph_service::llm`, re-exported as the CLI's `enrichment::llm_client`): the CLIs that call an LLM (`decompose_claims`, `protocol_gen`, `method_search`, `embed_bridge`, `rerank_bridges`, `ingest_git --enricher llm`) and the API server in a `genai` build | unset | Credentials for the Anthropic API. The OAuth token is used when both are set. With neither, the `epigraph` auto-detect selector finds no active provider and the caller fails. |
| `EPIGRAPH_CLAUDE_CREDENTIALS_FILE` | the same Anthropic client, with `CLAUDE_CODE_OAUTH_TOKEN` | unset | A file holding the current Claude login in the Claude CLI's shape (`claudeAiOauth.accessToken`), for a host where another process renews the login while the program runs. After a 401 to its OAuth token the client reads the file, for up to 5 seconds until it holds another token, and sends the call once more. The file is never written, and never read with an API key. Unset, or with no other token in the file, a 401 fails the call. |
| `ENRICHMENT_MODEL` | the same client | `claude-sonnet-5-6` | The model that client requests. |
| `EPIGRAPH_LLM_PROVIDER` | the API server, in a build with the `genai` feature | `anthropic` | The provider behind `POST /api/v1/analyze/unconstrained`: `anthropic`, `epigraph` (the first active registered provider), `mock`, or the name of a registered extension. Read once at startup (empty or blank is `anthropic`); a change needs a restart. The request's question is sent to it; the route requires `claims:admin`. A build without `genai` answers that route 503. |
| `ENRICHMENT_LLM_PROVIDER` | `ingest_git --enricher llm` | `epigraph` | The provider selector for the commit enricher; same values. |
| `ENRICHMENT_WINDOW_SIZE`, `ENRICHMENT_WINDOW_OVERLAP` | `ingest_git --enricher llm` | `20`, `5` | Commits per enrichment window, and how many of them overlap the next window. |
| `EPIGRAPH_GIT_AUTHOR_KEY_FILE` | `ingest_git` (when `--author-key-file` is not given), the git-ingest reconciler (when its config has no `author_key_file`) | unset | A file holding 64 hex characters (32 bytes, e.g. `openssl rand -hex 32`, mode 0600). Every git-author agent key, and the repository node's system agent key, is derived from this secret, so the key is not computable from the public `git log`. A live `--pr-ingest` or `--agent-key per-author` run without it is refused; a dry run uses a random secret. Changing it changes every author agent. |
| `EPIGRAPH_DEFAULT_ORCHESTRATOR_ID` | `ingest_git` | unset | The orchestrator agent's UUID when neither `--orchestrator-id` nor an `Epigraph-Orchestrator-Id` trailer (in the PR body, or in a commit message's trailer block) names one. A value that is not a UUID is refused. The git-ingest reconciler sets it from its `default_orchestrator_id`, so that key is a fallback too. |
| `EPIGRAPH_ORCHESTRATOR_KEY_FILE` | `ingest_git --pr-ingest` (when `--orchestrator-key-file` is not given) | unset | A file holding the orchestrator agent's own Ed25519 seed as 64 hex characters (mode 0600). It is read before any network call and signs the PR node when the PR's orchestrator is that key's agent, as `EPIGRAPH_REQUIRE_SIGNATURES` needs. Unset, or a key whose agent is not the PR's orchestrator, leaves the PR node unsigned with a warning; it is then refused where `EPIGRAPH_REQUIRE_SIGNATURES` is on. |
| `API_ENDPOINT` | `embed_bridge` | `http://localhost:8080` | The API's base URL for that CLI. |
| `NLI_SERVICE_URL` | `NliClient::from_env` (`epigraph-cli`, `enrichment::nli_client`) | unset | The URL of an NLI classification service, which is POSTed `{premise, hypothesis}`. Read by `atom_faithfulness_audit`, which refuses to run without it (step 10's maintenance jobs). Point it at `services/nli` running the real model, not `NLI_STUB=1`. The client sets no request timeout, so bound the run with the unit's `TimeoutStartSec=`. |
| `NLI_SERVICE_TOKEN` | `NliClient::from_env` (`epigraph-cli`) and `scripts/lib/nli_stance.py`; also the `services/nli` service itself | unset | The bearer token of that service: the same random value in the service's environment and in each client's (`openssl rand -hex 32`). The service scores nothing without it: it answers 503 when it has none and 401 to a request that does not carry it. The clients send it when it is set, so keep `NLI_SERVICE_URL` on the loopback or on `https://`. |

## 4. Database migrations

### How migrations are applied

Migrations are applied by the `epigraph-migrate` binary, run explicitly
**before** the API starts. You can run it by hand, as a oneshot unit ordered
before the API, or as an `ExecStartPre=` of the API unit. An `ExecStartPre=`
runs with the API unit's environment, so the migration DSN then sits in the
serving unit's environment file. A separate unit keeps it out.

The API binary does *not* migrate at boot unless `EPIGRAPH_MIGRATE_ON_BOOT=1`
is set in its environment (`true` and `yes` also work, case-insensitively and
ignoring surrounding whitespace). Any other value, including `0`, `false` and
the empty string, skips. Booting without migrating logs
`EPIGRAPH_MIGRATE_ON_BOOT unset — skipping migrations; run `epigraph-migrate``.
Several migrations (074, 075 and 084 among them) `RAISE` when their
preconditions do not hold, and the boot-time call site panics on failure, so
an unattended boot-time apply turns a precondition failure into a crash loop.
Keep migration an explicit step. When it is set, the server migrates on the
migration DSN by the same rule as `epigraph-migrate` below (not on its request
pool, whose role has no DDL privilege), on a pool it closes before serving.

`epigraph-migrate` reads `MIGRATION_DATABASE_URL`, falling back to
`DATABASE_URL` with a `WARN`. That WARN is shown only when `RUST_LOG` enables
`warn` (for example `RUST_LOG=info`); the default filter shows errors only.
The two are different credentials on purpose.
Applying migrations needs **DDL privilege on every tier-A table** (from
migration 074 on, the migrator drops column defaults and creates 23
triggers), which is strictly stronger than either of the other two roles:

| Role | Holds | Can it migrate? |
|---|---|---|
| `epigraph_app` | the application's DML | **No.** After 074 it cannot even `ALTER TABLE … SET DEFAULT`; `tenancy_required.rs` asserts that. |
| `epigraph_maintenance` | `SELECT, INSERT, UPDATE` schema-wide (migration 070), plus the grants listed in section 5 | **No.** No DDL at all. |
| the migration role | table ownership / DDL | Yes. This is what `MIGRATION_DATABASE_URL` points at. |

The fallback keeps a unit that sets only `DATABASE_URL` working, with a
warning. It is not an end state: the serving process must NOT hold DDL
privilege.

`epigraph-migrate` honours `-- no-transaction` migrations (the flag is carried
into the compile-time `migrate!()` literal).

### The success marker and the refusals

On success `epigraph-migrate` prints one stdout line that starts with
`migrations: ok` and names both heads:

```
migrations: ok db_head=<n> binary_head=<n> applied=<k>
```

`applied` counts the embedded migrations this run applied. When the
deliberate-rollback opt-in below is used, ` db_ahead_of_binary=allowed` is
appended. A fresh database at a build whose newest migration is
`194_retracted_bba_delete_guard.sql` is expected to print
`migrations: ok db_head=194 binary_head=194 applied=158`.

It exits nonzero, prints `migrations: FAILED: <reason>` on stderr, and never
prints the marker, when:

* the database is **ahead** of the binary. `_sqlx_migrations` holds a
  successful version this build does not embed: either above the binary's
  highest embedded migration, or one that fills a gap below it, which the
  head alone cannot show. The numbering has gaps (at version 194: 35, 93–99,
  102–104, 113, 133–139, 142, 143, 145–147, 151, 152, 155–157, 160, 167, 177,
  178, 182, 187 and 192), and a newer build may fill any of them. The one
  exemption is version `035`, a private repository's migration known to be
  benign (`KNOWN_FOREIGN_VERSIONS` in `crates/epigraph-api/src/migrate.rs`).
  The reason reads
  `REFUSING: the database has N applied migration version(s) this binary does not embed: [...]`.
  The binary is stale: deploy one built from the revision that applied those
  versions, which the refusal lists. Nothing is applied. For a *deliberate*
  rollback to an older build, re-run with `--allow-db-ahead` or
  `EPIGRAPH_MIGRATE_ALLOW_DB_AHEAD=1`. The variable also covers
  `EPIGRAPH_MIGRATE_ON_BOOT=1` on the server. The run then applies the
  pending migrations it embeds, leaves the unknown ones in place, prints a
  `WARNING` naming them, and appends `db_ahead_of_binary=allowed` to the
  marker line;
* after running, any migration embedded in the binary is not recorded as
  successfully applied (`database schema head is ... below this binary's embedded head ...`);
* sqlx itself fails, for example on a checksum mismatch because an applied
  migration file was edited (`sqlx::migrate failed: ...`). Migrations are
  append-only; see `migrations/README.md`.

The `035` exemption rests on a measurement of one long-lived database
recorded in `migrations/README.md`. If a deployed database carries any other
non-embedded version, the first strict run refuses (fail-closed, nothing
applied) until the version is identified.

Both checks and the run itself happen on one connection that holds sqlx's
migration advisory lock, so a second `epigraph-migrate` (or a boot-time
migrate) cannot slip a newer migration in between the check and the run. Two
migrators started together against a *fresh* database can still fail one of
them with a `40P01` deadlock between that lock and a
`CREATE INDEX CONCURRENTLY` migration. The losing run exits nonzero without
the marker, and re-running it is safe.

**What this cannot catch.** A database that stops at an older head *because
the binary itself is stale* (built before the newer migrations existed) still
reports `ok`. The binary cannot know migrations it was never built with, so
nothing inside it can tell "at my head" from "at the head the deployed code
requires". A head-59 build on an empty database exits 0. The marker shows
`binary_head`, so compare it with the newest file in `migrations/` for the
revision you meant to deploy. Making that comparison automatic needs the
expected head supplied from outside the binary.

### Check the schema, not only the ledger

`_sqlx_migrations` records that a version ran. It does not show that every
object of that version exists as its file states it: a table that was there
before migration 001, or a change made by hand, passes every ledger check, and
the first statement that names a missing column then fails in production.
`scripts/schema_diff.py` compares the catalogs themselves:

1. Create an empty throwaway database and run the release's `epigraph-migrate`
   on it. This is the reference.
2. Set `SCHEMA_DIFF_REFERENCE_DSN` to it and `SCHEMA_DIFF_TARGET_DSN` to the
   database to check, in the environment. Any login that can connect will do:
   the script reads catalogs only, in a read-only transaction, and prints
   neither DSN.
3. Run `scripts/schema_diff.py --accepted <file>`. It prints each difference
   that is not in the file and exits 1 if there is one, 0 if there is none, and
   2 if nothing was compared. Treat 1 and 2 as a stop.

Run it before the binaries are replaced, against a restored copy of the target
that has the release's migrations applied, so that a missing object stops the
deploy; and once more on the target itself after its migrations. On a target
that still lacks migrations of the release, their objects are listed too.

The accepted file holds the lines as the script prints them. The digest that
ends a line covers both definitions, so an accepted object that changes again is
reported again. Keep the file outside this repository, since it names the tables
of one deployment. The script does not compare grants, owners or sequences (its
header has the list).

### Stale binaries from a shared target directory

`sqlx::migrate!("../../migrations")` is a proc-macro that embeds the
migration file list **at compile time**, resolved relative to the crate being
compiled. If several checkouts share one `CARGO_TARGET_DIR`, and another
checkout last built `server` or `epigraph-mcp-full` at an older revision, the
build can reuse the cached artifact. You then install a binary whose embedded
migration list predates the checkout you think you are building from.

Symptoms on deploy. Watch the `epigraph-migrate` run, not the server: the API
does not migrate at boot, so it says nothing about migration state.

* `epigraph-migrate` exits 0 and applies nothing.
* `_sqlx_migrations` is missing the migration version your revision added.
* `information_schema.columns` confirms the new column does not exist.
* The health check passes. The binary does not crash; it just does not know
  about the new migration.

Pre-deploy check, BEFORE you stop the running units:

```bash
strings "$CARGO_TARGET_DIR/release/server" \
    | grep -E '<expected_new_migration_filename>' || \
        echo "STOP: new migration not embedded — cargo clean + rebuild before deploy"
```

`strings` finds the migration filename as a string literal in the binary's
sqlx metadata. If grep is silent, the build is stale: do not install it.

The fix:

```bash
cd <deploy-checkout>
cargo clean -p epigraph-api -p epigraph-db
SQLX_OFFLINE=true CARGO_INCREMENTAL=0 cargo build --release --locked \
    -p epigraph-api -p epigraph-mcp
SQLX_OFFLINE=true CARGO_INCREMENTAL=0 cargo build --release --locked \
    -p epigraph-cli --bin recompute_claim_belief
# stop <your-mcp-units> and <your-api-unit>, install the binaries, start the API, then the MCP units
psql '<migration DSN>' -c \
    "SELECT version FROM _sqlx_migrations ORDER BY version DESC LIMIT 5;"
```

`cargo clean -p epigraph-api -p epigraph-db` is the step that evicts the
stale artifact. Those two crates call `sqlx::migrate!()` and re-export it,
and the crates that depend on them are rebuilt as a side effect. Run the
`strings` check again before installing.

### `-- no-transaction` migrations (063–066 and later)

Migrations 063–066 run `CREATE INDEX CONCURRENTLY`. Later migrations that do
the same follow the same rules. What an operator must know:

* **They hold no `ACCESS EXCLUSIVE` lock**; that is why they are concurrent.
  Writes to `claims`, `evidence` and `edges` continue throughout.
* **sqlx cannot roll them back.** There is no enclosing transaction, and the
  `_sqlx_migrations` bookkeeping is not atomic with the DDL. A failure leaves
  an **INVALID index** behind and no migration row.
* **One statement per file, deliberately.** sqlx sends a whole migration file
  as one simple query. PostgreSQL wraps a multi-statement simple query in an
  implicit transaction block, and `CREATE INDEX CONCURRENTLY` inside one fails
  with SQLSTATE 25001. Do not merge 063–066 into one file; a test fails if you
  do. `migrations/README.md` has the full explanation.

**Detection:**

```sql
SELECT c.relname FROM pg_class c JOIN pg_index i ON i.indexrelid = c.oid
 WHERE NOT i.indisvalid;
```

**Recovery.** Drop the leftover BEFORE running the migrator again.
`IF NOT EXISTS` skips an index that exists in an invalid state, so a re-run
without the drop builds nothing and still records the migration as applied. If
that has happened, drop the index and apply the migration's file by hand: the
migrator will not run it again.

```sql
DROP INDEX CONCURRENTLY <name>;
```

**Window.** `CREATE INDEX CONCURRENTLY` waits for every transaction older
than itself in the same database. `drain_jobs` runs with a
`statement_timeout` of 45 minutes by default (`EPIGRAPH_JOB_STATEMENT_TIMEOUT_MS`),
so one long clustering job can stall these migrations for that long. A
`SET LOCAL lock_timeout` in a `-- no-transaction` file is *legal* but
useless: outside a transaction block it is a silent no-op with a `WARNING`,
and it would not bound this wait even if it took effect. Run them in a quiet
window with the timers stopped, or check first:

```sql
SELECT max(now() - xact_start) FROM pg_stat_activity
 WHERE state <> 'idle' AND datname = current_database();
```

### Lock-heavy migrations: 062 as the pattern

`ADD COLUMN ... NOT NULL DEFAULT ...` is metadata-only on PostgreSQL 11 and
later, so widening `claims` does not rewrite the table. Measured against a
5,000,000-row / 1028 MB copy of `claims` on PostgreSQL 16.2, migration 062's
two-column `ADD COLUMN` took **3.5 ms** and the `NOT VALID` CHECK **3.6 ms**,
with `pg_relation_size` identical before and after. Every constraint it adds
is `NOT VALID`: new rows are checked, existing rows are not scanned.
Validation is migration 075's job.

**That is duration, not locks.** Each `ALTER TABLE` still takes
`ACCESS EXCLUSIVE`, and sqlx runs the whole file in one transaction, so each
lock is held until `COMMIT`. By its last table, 062 holds `ACCESS EXCLUSIVE`
on **25 tables at once**, `claims` among them. `SET LOCAL lock_timeout = '3s'`
bounds how long each `ALTER TABLE` *waits*, not how long the transaction
*holds*. While one is queued behind a long-running reader, it blocks every
new query on that table for up to 3 s. The worst case on a busy cluster is a
series of rolling 3-second stalls ending in a rollback and a restart from
table 1. Run such migrations in a quiet window, expect to retry, and
pre-check with the `pg_stat_activity` query above. If 062 aborts on its
`lock_timeout`, sqlx records no row and the fix is to re-run it: the whole
file is `IF NOT EXISTS` / catalog-guarded and applies cleanly a second time.

Many later migrations set `lock_timeout = '3s'` (111–121, 144–150 and others).
The same advice applies to them: on a timeout, re-run in a quiet window.

062 also creates `idx_agents_default_group`, an ordinary `CREATE INDEX` inside
its transaction.

062's `DEFAULT 'public'` and `DEFAULT <world group>` were transition artifacts
and were dropped by migration 074. Do not build anything that relies on them.

### Deleting a group is a maintenance-window operation

Migration `062` adds 25 `owner_group_id → groups(id)` foreign keys, all
`ON DELETE RESTRICT`, and **none of them is indexed**. The partial indexes in
`063`–`065` lead on `owner_group_id` but predicate on `visibility`, and the RI
check for a RESTRICT parent delete is an unqualified `owner_group_id = $1`
lookup, so none of them can serve it.

`DELETE FROM groups` is blocked outright by migration `060`'s trigger. Its
documented escape hatch,

```sql
SET LOCAL epigraph.allow_group_delete = 'yes';
```

therefore costs **25 sequential scans, one of them on `claims`**, inside the
deleting transaction, with row locks held throughout. Do it in a maintenance
window. An online deprovisioning path must first add plain
`(owner_group_id)` indexes on the tables it touches.

## 5. The maintenance DSN and the maintenance timers

### What it is

`MAINTENANCE_DATABASE_URL` is the DSN every background writer connects on:
the CLI binaries, the two maintenance timers (`replay_deferred_cascades` on
`epigraph-cascade-replay.timer`, `drain_jobs` on `epigraph-jobs-drain.timer`),
and the operator scripts under `scripts/`. It should differ from
`DATABASE_URL` **only in the role**: a non-superuser LOGIN that is a member of
`epigraph_maintenance`, so `epigraph_bypass()` is true on it.

### A request-serving process never holds it

The API `server` and `epigraph-mcp-full` on every transport (`--listen` for
HTTP units, stdio for agent containers and operator MCP configurations)
**refuse to start, with exit 1, when the variable is set**, in every
environment, with no override:

```
ERROR: MAINTENANCE_DATABASE_URL is set; a request-serving process never holds the maintenance DSN (operator decision D9). Remove it from this unit's EnvironmentFile; cascades are applied by epigraph-cascade-replay.timer.
```

An exported-but-empty value carries no credential and counts as unset. Unset
is the only supported state for these units. Each logs one INFO line on the
`tenancy.maintenance` target at boot:

```
maintenance surface not served by this unit (D9); cascades defer to epigraph-cascade-replay.timer, jobs run on epigraph-jobs-drain.timer
```

What that means for callers:

* **Cascades defer.** Every supersede, dedup, consolidation and
  match-candidate retirement commits the caller's act and returns its normal
  status (HTTP 200/201, MCP success) with
  `cascade = {status: "deferred", reason, audit_event_id}`. A
  `cascade.deferred` row is written in the act's own transaction. The replay
  timer applies it, normally within about two minutes. Clients must not retry
  the act.
* **The maintenance surface answers MOVED** (structured, non-retryable,
  nothing written).
  * HTTP: `501` with
    `{"error":"maintenance_surface_not_served","runs_on":{...},"retryable":false,"decision":"D9"}`.
    This covers `GET /api/v1/claims/needing-embeddings` (`runs_on` names
    `embed_backfill`; the route also requires `claims:admin`),
    `POST /api/v1/themes/recompute-centroids` (`runs_on` names
    `recompute_theme_centroids`; also `claims:admin`) and EVERY
    privatization lifecycle route, the GETs included (`runs_on` kind `none`).
  * MCP: JSON-RPC `-32600` with `data.status = "moved"` for
    `recompute_beliefs` (→ `recompute_claim_belief`), `backfill_embeddings`
    (→ `embed_backfill`) and `sweep_semantic_duplicates` (→ the
    `sweep_semantic_duplicates` CLI).
  * `embed_backfill` also fills NULL `workflows.goal_embedding` (the
    workflow write paths embed the goal best-effort), so one schedule covers
    both columns.
* **No job runs in the server.** It builds no job pool and no maintenance
  pool, and starts no job runner and no stale-job reaper. `drain_jobs` drains
  the queue.

**The privatization lifecycle and reclassification.** No request-path route
changes an existing node's partition. Moving public claims into a group is
the maintenance CLI's job: `epigraph-operator restrict-claims` (section 9),
reversed by `reown-reverse`.

### Connection budget

The API process opens its application pool only: **10** connections per
replica by default, `EPIGRAPH_DB_MAX_CONNECTIONS` to change it (section 3's
`server` table; `EPIGRAPH_DB_STATEMENT_TIMEOUT_MS` bounds each statement on
it). Keep the sum over every process below Postgres' `max_connections` minus
its reserved slots. Each `epigraph-mcp-full` process opens **10** on the application DSN
(`EPIGRAPH_MCP_DB_STATEMENT_TIMEOUT_MS` bounds each statement on them).
The timers add, while they run, up to 11 for `replay_deferred_cascades` (the
`MaintenancePool` cap, below) and up to 4 for `drain_jobs`, plus the one
connection that holds its advisory lock.

### The timers refuse the fallback

`replay_deferred_cascades`, `drain_jobs`, the `sweep_semantic_duplicates` CLI,
the `unmark_duplicate` CLI and `backfill_evidence_type` require
`MAINTENANCE_DATABASE_URL` to be SET. The documented fallback to
`DATABASE_URL` is refused, so the application DSN never runs maintenance
work.

- An un-mark has no deferred form. The `unmark_duplicate` CLI is the only
  process that completes one: MCP `unmark_duplicate` and HTTP
  `POST /api/v1/claims/:id/undedup` refuse on a request server.
- `drain_jobs` also refuses a connection that does not satisfy
  `epigraph_bypass()`, whether or not row security is active yet.
- Each timer and the sweep take their own session advisory lock, so a
  hand-run beside the timer does nothing (`{"locked": true}`, exit 0).
  `unmark_duplicate` takes the replay's lock instead. While a replay holds
  it, `unmark_duplicate` exits 1 with nothing written.
- `replay_deferred_cascades --report-only` prints
  `{"pending","stuck","oldest_age_s","unwalked","oldest_unwalked_age_s","waiting","oldest_waiting_age_s"}`
  in a read-only transaction and takes no lock. Use it as the staleness check.

`decompose_claims` needs the maintenance DSN only on its maintenance path. A
scheduled decomposition run in an agent container should pass
`--as-agent <agent id>`, the agent its API token acts as. It then runs on the
application login in `DATABASE_URL`, through row-level security, and needs no
maintenance DSN. See the binary's module doc, "Running as an agent".

### The maintenance role's grants

Migration 070 grants `epigraph_maintenance` `SELECT, INSERT, UPDATE`
schema-wide. Migration 119 grants it DELETE on the tables the job handlers
delete from (`jobs`, `graph_cluster_runs`, `graph_clusters`, `cluster_edges`,
`claim_cluster_membership`, `claim_themes`). Migrations 115, 117 and 118
grant the cascade's. Later migrations add DELETE where a maintenance verb
needs it: `frames` (158, for `epigraph-operator delete-frames`; moved off the
role by 410 to the custodial delete definer's owner),
`recall_events` and `events` (186, for `prune_recall_events`), and
`cluster_centroids` (560, for `delete_empty_centroids`, which deletes the
centroids no cluster member is left of; a dry run without `--apply`; do not
apply while a clustering script runs). The sealed-content tables are
deliberately not granted. 119 also removes the application role's ability to
enqueue any job: `jobs_app`'s WITH CHECK admits only a privileged session.

The login you create for `MAINTENANCE_DATABASE_URL` gets all of this through
its membership (section 2, step 5). A login that satisfies
`epigraph_bypass()` but lacks these grants passes the boot probe and fails on
first use, which is worse than failing at boot.

`GroupMembershipRepository::list_live_for_agent` reads through
`public.epigraph_live_memberships()`, a `SECURITY DEFINER` function that
migration 077 `REVOKE`s from `PUBLIC`. Only the schema owner, `epigraph_app`
and `epigraph_maintenance` (and so its members) may EXECUTE it. A login
outside those that resolves a viewer fails with
`42501 permission denied for function epigraph_live_memberships`.

### If it is unset on a CLI binary

The other CLIs fall back to `DATABASE_URL` and log a WARN
(`MAINTENANCE_DATABASE_URL is not set; background writes will run on the ...`).
The operator's `DATABASE_URL` is itself an explicit act there.
`epigraph_db::assert_maintenance_privilege` refuses to start once row security
is active on a protected table and the connection cannot bypass it. The
refusal deliberately is *not* an unconditional `epigraph_bypass()` assertion,
because migration 060 downgrades `insufficient_privilege` on its
`CREATE ROLE` to a NOTICE, so on a cluster where that fired the role may not
exist at all.

**The arming signal is `ENABLE`, not `FORCE`.** The probe keys on
`relrowsecurity OR relforcerowsecurity`. A policy filters every role except
the table's owner and holders of `BYPASSRLS`; `FORCE` only *additionally*
subjects the owner. The roles background writers connect as are non-owners
without `BYPASSRLS`, so plain `ENABLE ROW LEVEL SECURITY` already truncates
their results. This matters at two moments: the window between the migration
that applies policies and the one that adds `FORCE` (they are separate
migrations), and after an operator pulls the documented
`ALTER TABLE … NO FORCE ROW LEVEL SECURITY` kill switch, which drops FORCE and
leaves the policies enabled. A FORCE-only probe would be disarmed in both.

**The kill switch covers every FORCEd relation, not only 079's list.**
Migration 079 FORCEd 35 relations. Later migrations FORCE the tables they
create (080, 082 and 083 the privatization tables, 173 the two harvester
tables, and others), and `docs/runbooks/079-undo.sql` is maintained to name
them. The API's boot assertion counts the **catalog**, not 079's array, so
running an undo script from an older tree un-FORCEs only part of the set and
leaves the API refusing to boot on a **partially** FORCEd set: the rollback
becomes an outage. Always run the script from the tree you are rolling back
to, and finish with the VERIFY query at its foot, which is what detects a
partial flip.

### It must name the same database as `DATABASE_URL`

A maintenance DSN pointing elsewhere does not error: it reads zero rows and
writes nowhere. So `maintenance_database_url` compares the two **effective**
database names (the path, or the role name when the DSN is pathless, exactly
as libpq defaults it) and refuses on a mismatch. **Host and port are compared
but only WARN.** Refusing on host equality would fail every deployment where
`localhost`, `127.0.0.1` and a container DNS name denote the same server. The
residual risk is real: a `MAINTENANCE_DATABASE_URL` copied from staging
beside a production `DATABASE_URL` names the same database `epigraph` on a
different cluster, and produces a warning naming both endpoints, not a
refusal. **Read that warning.**

### Pool sizing and the recompute binaries

`MaintenancePool` uses one cap of 11 (10 for work, 1 for the connection the
bypass lease holds) for every CLI binary that uses it. sqlx opens connections
lazily, and most of these binaries are single-threaded, so this is a ceiling
rather than a workload. A cron fleet running several of them at once against
production PostgreSQL has a correspondingly higher ceiling.

`recompute_claim_belief` and `recompute_betp` drive `--concurrency`
concurrent futures on a single task (`buffer_unordered`), borrowing the one
viewer the maintenance session owns.

* **Connection demand:** at most `--concurrency` claims are in flight at
  once, plus the one connection the lease pins. `--concurrency 10` exactly
  saturates the cap.
* **Parallelism:** the per-claim work is dominated by database round trips,
  which interleave on one task. Any CPU-bound stretch of the Dempster–Shafer
  math serialises against its peers. Expect normal wall-clock time on an
  IO-bound cohort and a longer run on a compute-heavy one. **No test covers
  this.** `run_for_real` and `run` live inside their binaries, where Cargo
  integration tests cannot reach them, so a regression shows up as run
  duration, not as a red build.
* **A PANIC inside one claim stops the run**, and the binary says so.
  Ordinary per-claim FAILURES are counted into `errors` and printed, and the
  exit-2-on-errors behaviour applies. The panic unwinds through the
  combinator, so the up to `--concurrency − 1` sibling futures in the buffer
  are dropped at their await points, and one that had begun a per-frame write
  but not committed it simply stops. A handful of claims beyond the panicking
  one can therefore be left partially recomputed. Both binaries are
  idempotent and re-runnable: the remedy is a re-run, and nothing needs
  unpicking by hand.
* **A reversible `recompute_claim_belief` run takes `--snapshot <wave file>`**
  (optionally `--wave <name>`). Each claim is then one transaction (row lock,
  recompute, read-back) whose `belief_cache::WaveRecord` is appended and
  synced before it commits. `restore_belief_cache --from <wave file>` then
  puts back exactly the run's pre-images by compare-and-swap, and leaves any
  claim a later writer changed (`superseded_since_wave`).
  * The wave file must be absent or empty.
  * A file that cannot be opened stops the run before any write. A record
    that cannot be written rolls its claim back and stops the run with
    exit 3.
  * A dropped or panicking claim mid-transaction is rolled back, so the file
    never misses a committed write. At worst it holds a record of a write
    that never committed, which a restore reports as `already_restored`.
* **`recompute_claim_belief` vacates a claim whose last cache-owning BBA was
  retracted** (backlog 8b3401d2). Such a claim has no owner frame, which the
  recompute otherwise leaves as it was; when it still holds a cache, it takes
  the explicit vacuous value a retraction writes today (Bel 0, Pl 1, BetP
  .5 on `binary_truth`, `not_enough_info`; never NULL). This repairs a claim
  retracted before the retract path learned to vacate. The change is
  recorded in the wave file like any other, so a restore puts the recorded
  cache columns back (not `open_world_mass`, which no wave record carries;
  the vacate sets it to 0), and counted on the `vacated:` line. A claim that
  never had cache-owning input (the residue), a claim whose only retracted
  row is the ingest template, a compound, a claim with no cache, and a claim
  whose cache is already the vacuous value are not vacated. The queue drain does the
  same for every claim it takes. To find candidates, run `cache_owner_audit`
  and list its `ownerless_cached` claims with `all_retracted` and not
  `vacuous`.
* **A writing `recompute_claim_belief` run checks the belief modes first**
  (backlog a7ab715d), as `recompute_betp` and `backfill_factors` do. Before
  it opens the database it reads the API's `/health` → `belief_modes`
  (`EPIGRAPH_API`, else `EPIGRAPH_API_URL`, else `http://127.0.0.1:8080`) and
  exits 3, writing nothing, when any mode differs from its own or cannot be
  read. It also exits 3 under any `EPIGRAPH_ATOM_FOLD` other than `legacy`:
  the owner-frame recompute it calls folds only the legacy way. Run it from
  the API's environment, with the API reachable. `--dry-run` is exempt.
  Exit 3 is also the wave-file STOP above; stderr says which.
* **A writing `recompute_claim_belief` run passes a disk gate before every
  batch** (backlog 1ea4f6bf; `recompute_betp`'s `DiskGate`). It needs
  `--disk-path <path on the database's data volume>` and
  `--disk-check-cmd <backup and archive health check>`, or an explicit
  `--no-backup-check`; clap refuses a writing run without them (exit 2).
  The id list is worked in batches of `--batch-size` (default 1000). Before
  each batch, the volume's free space less the batch's projected writes
  (`--projected-bytes-per-claim`, default 65536: WAL and archive, plus the
  wave file's records when it is on that volume) must stay at or above
  `--min-free-gb` (default 20), and the check command must exit 0. A failure
  stops the run before that batch writes (exit 4, `STOPPED by the disk
  gate`); what committed before it is recorded, so the wave file restores
  it. The wave file's own volume is not gated: a record that does not fit
  already rolls its claim back and stops the run (exit 3). The projection
  default is `recompute_betp`'s provisional figure; measure it for this
  binary before relying on a tight headroom. `--disk-path` must be a path
  the operator's user can `df` on the database's filesystem, or the gate
  fails closed at batch 1 (exit 4).
* **A `--snapshot` run writes `<wave file>.run.json` before its first
  write**: the run's belief modes, whether `--allow-mode-skew` overrode the
  mode check, and its disk gate, including a `--no-backup-check` opt-out
  (as `recompute_betp` records its runs). Keep it with the wave file.

### The Python scripts

`scripts/maintenance_dsn.py` mirrors the precedence and the database-name
refusal. It is standard library only, so the scripts that need the rule but
not numpy do not acquire a numpy dependency.
`scripts/theme_lib.py::maintenance_dsn` re-exports it for the theme scripts.

**A script that writes refuses a login that sees a subset** (backlog
62bdae04). On its connection, before it reads or writes any data, it calls
`maintenance_dsn.require_maintenance_session`, which asks the database's own
`epigraph_bypass()`. A login that is not a member of `epigraph_maintenance`
(and whose current role is neither a superuser nor BYPASSRLS; a role set on
the connection is what counts there) is refused with `does not bypass
row-level security on claims`, a `NotMaintenanceSession` error and a non-zero
exit; in earlier releases a DELETE hit only the visible rows and the script
exited 0, while an UPDATE did the same or failed part-way on a row-security
error. So every scheduled job that runs one of these scripts to write needs
the maintenance login.

A dry run of one of them is not refused, so a read-only login still works for
it; it prints a WARNING that its counts cover only what that login reads. Not
checked, so they can still see a subset without saying so: a read-only script,
a script that writes only through the API (`classify_paper_document_type.py`,
`fuzzy_dedup_claims.py`, `update_theme_workflow_steps.py`), and
`run_assessment_worker.py`, whose only write is to `assessment_queue`.
`audit_claims_content_hash_agent.py --apply-constraint` is refused like a
writing script, because it first counts the duplicates that block its index;
its DDL also needs the owner of `claims`.

The precedence carries a refusal that is not optional politeness. Giving
`MAINTENANCE_DATABASE_URL` precedence means that an operator who points
`DATABASE_URL` at a scratch database, while a sibling job has that variable
exported, would otherwise have every write in this family silently
redirected, and several of these scripts write.

**The scripts have no built-in DSN.** A script that opens a database
connection connects on `--database-url` when given, else on
`MAINTENANCE_DATABASE_URL`, else on `DATABASE_URL`. With none of them it
refuses to start (`maintenance_dsn.NoDatabaseConfigured`, a `RuntimeError`
naming the variables) before it connects to anything. `--help` and an explicit
`--database-url` work with no environment; an explicit `--database-url` also
skips the same-database check between the two variables, since the flag is
not chosen by environment precedence. Earlier releases fell back to hard-coded
DSNs naming privileged roles on a database named like the production one, so
a scheduled run whose environment file was missing went there instead of
failing; set the variable in every scheduled job's environment before
deploying this release. Three scripts differ:

- `scripts/run_assessment_worker.py` has no `--database-url`. It reads on
  `DATABASE_URL` and writes on `MAINTENANCE_DATABASE_URL`, else
  `DATABASE_ADMIN_URL`, and exits at startup unless both are set.
- `scripts/subcluster_outliers.py` is read-only and stays off the maintenance
  login: `--database-url` or `DATABASE_URL`. Give it a read-only login;
  nothing enforces one.
- `scripts/lib/tiered_enrichment.py --claim-id` takes `--database-url` only and
  never reads the environment, so a privileged `DATABASE_URL` exported for
  another job is not used for it.

**Every login that runs the theme scripts needs two grants.** Every theme
label path (`label_themes_llm.py`, including `--dry-run`, `cluster_claims.py`,
`evidential_clustering.py`, `refine_clusters.py`,
`seed_themes_from_textbooks.py`, `anchor_papers_to_themes.py`) filters its
label samples through `scripts/theme_lib.py::not_intake_owned` (directly or
through `public_label_source`), which reads the bug-report intake's
two tables: `bug_report_intake_settings` (migration 207) and
`bug_report_intake_marks` (migration 272). The maintenance role already holds
SELECT on both. Any login outside it fails such a query with 42501, and the
run stops (fail-closed: it never samples without the exclusion): a read-only
role you created for dry runs, and equally a SCHEDULED theme job whose login is
not the maintenance role. `epigraph_app`, for one, holds SELECT on the settings
table (207) but nothing on the marker table, so a job on an application-role
login that passed before 272 fails every label query after it. Before
deploying 272, check which login every scheduled theme job uses; move such a
job to the maintenance DSN, or grant a dedicated read-only login both tables,
on the migration (superuser) DSN:

```sql
GRANT SELECT ON public.bug_report_intake_settings TO <readonly_login>;
GRANT SELECT ON public.bug_report_intake_marks TO <readonly_login>;  -- 272 and later
```

Grant nothing else on `bug_report_intake_marks`, and never grant it to
`epigraph_app`: it records which agent filed which report, which the
application role is deliberately not given (272). Below migration 272 the
second statement fails with 42P01; run the first alone. The theme scripts of a
build that includes 272 need the database migrated to 272 first.

## 6. Session settings and connection poolers

### `EPIGRAPH_SESSION_GUC_MODE`

| Value | Meaning |
|---|---|
| *unset* (default), or anything other than `transaction` | `session`: the fast path |
| `transaction` | every scoped read runs inside a transaction |

Tenancy context reaches the database as session settings, stamped once per
connection checkout by `ScopedPool`, in one extra statement and no
transaction. Every checkout stamps FIVE settings: `epigraph.group_ids`,
`epigraph.writable_group_ids` and `epigraph.principal_id` (the tenancy
three), plus `epigraph.elevation_id` and `epigraph.family_id`, which are
empty for every viewer that is not elevated. The release scrub clears all
five. The recording builds (the API, and the MCP server on `--listen`) also
declare `epigraph.access_recorder` once per connection (section 10).

**Behind a transaction-mode pooler that mechanism silently fails.** A
`set_config(..., is_local = false)` on one statement is not visible to the
next, so every row-security policy would collapse to
`visibility = 'public'` and `epigraph_principal_id()` would be NULL. That is a
*fail-closed* failure: no errors, no 500s, just permanently empty result sets
that look like data loss.

**The boot probe.** The API and the MCP server therefore run
`ScopedPool::probe_session_gucs()` right after the pool connects. It:

1. acquires a connection and stamps a sentinel into all five settings,
   through the *same* `set_config` statement the request path uses, not a
   scratch setting;
2. reads them back **as a second statement on the same handle**: they must
   still carry the sentinel;
3. releases the connection, acquires again, and asserts they are now empty.
   That proves the `after_release` scrub is running, because step 1 is what
   put values there.

Stamping the real settings is what makes the check non-vacuous. A probe that
stamped a scratch setting and then checked the tenancy settings would read
empty whether or not the scrub ran.

If step 2 fails, the API **refuses to serve**:

```
FATAL: session GUCs do not survive between statements on one pooled connection.
This deployment is behind a transaction-mode pooler. Set
EPIGRAPH_SESSION_GUC_MODE=transaction to switch every read to begin_as, or
point DATABASE_URL at a session-mode endpoint.
```

On success it logs `Session-GUC probe passed`.

**When to set `transaction`.** pgbouncer with `pool_mode = transaction`, or
RDS Proxy without session pinning, in front of `DATABASE_URL`. Setting it
skips the probe (a `WARN` says so), and every scoped read runs inside
`ScopedPool::begin_as`. **Measured cost: two extra round trips per read**
(`BEGIN` and `COMMIT`). Prefer pointing `DATABASE_URL` at a session-mode
endpoint if one exists; the fallback is supported, not recommended. Elevation
fails closed behind a transaction-mode pooler, because the per-connection
recorder declaration does not survive (section 10).

A typo (`EPIGRAPH_SESSION_GUC_MODE=tranaction`) selects `session`, and the
probe then proves whether that was right. Failing over to the slow mode on a
typo would hide the misconfiguration behind a permanent latency cost that
nobody attributes.

**Not exercised in this repository's CI:** the *refusal* half. There is no
pgbouncer-in-transaction-mode fixture here, so the pooler's behaviour is
reasoned about, not measured. Verify it against staging before you rely on
it in production. What *is* covered: the verdict is a pure function
(`pool.rs::probe_verdict`). Its unit tests pin that a lost stamp is diagnosed
as a pooler and names `EPIGRAPH_SESSION_GUC_MODE=transaction`, that a
carried-over stamp is diagnosed as a dead scrub, and that an all-empty
observation is reported as the former, not the latter.

### The release hook costs two round trips on every connection

`after_release` runs the scrub statement on every release from a
`ScopedPool`, unconditionally. On a loopback cluster (3000 sequential
statements through `psql`) `SELECT 1` took 0.15–0.19 s and the scrub
0.19–0.20 s: **about 55 µs per release**, of which the statement itself is
about 13 µs and the rest is the round trip. Over a real network hop the round
trip dominates, so budget one extra p50 RTT per released connection for it. It
is not conditional: a scrub that only runs when someone remembered to set a flag
is not a security control.

Before the scrub, the hook sends `BEGIN; ROLLBACK`, so a connection never
returns to the pool with a transaction open. That is a second round trip: one
checkout, `SELECT 1` and release through a `ScopedPool` on a loopback cluster
went from about 0.29 ms to 0.36 ms (debug build, 5000 per round), **about 65 µs
per release**. If either statement fails the connection is closed, not reused.

After the tenancy backfill on an upgraded database, run
`REINDEX INDEX CONCURRENTLY idx_claims_world_owned;`. That index is
corpus-sized when `066` builds it on a populated database, because
`owner_group_id` then defaults to the world group and the partial predicate
matches every row. The backfill empties it without reclaiming the pages.

## 7. The HTTP surface

### The anonymous surface is an allowlist

Every route requires a Bearer token, except these 25 paths in the `db` build
(the only build that serves):

| Paths | Why they are anonymous |
|---|---|
| `GET /health` | Stateless. Load balancers cannot mint a token. |
| `GET /api/v1/openapi.json` | A client cannot read the schema that tells it how to authenticate if reading it requires authentication. |
| 12 `/elevate/...` paths: `/elevate/enroll/:id` with `/challenge` and `/finish`; `/elevate/:ticket` with `/challenge` and `/assert`; `/elevate/act/:id` with `/challenge` and `/assert`; the assets `/elevate/assets/enroll.js`, `/elevate/assets/elevate.css` and `/elevate/assets/elevate.js` | The passkey enrollment, elevation and admin-act confirmation ceremonies. They are opened on the device that holds the authenticator, with no token to present. The id in the path and the passkey are the credentials, and all of them answer 503 when no relying party is configured (section 10). |
| 11 OAuth and discovery paths: `/oauth/token`, `/oauth/register`, `/oauth/revoke`, `/oauth/introspect`, `/oauth/authorize`, `/oauth/callback`, `/oauth/authorize/consent`, `/oauth/:provider/auth-url`, `/oauth/:provider/exchange`, `/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource` | Discovery and token issuance must come before authentication. |

`crates/epigraph-api/tests/public_router_allowlist.rs` pins this list
(`PUBLIC_ALLOWLIST_DB`, `OAUTH_ALLOWLIST_DB`) and fails the build if another
path becomes anonymous.

Everything that returns claim content, claim-derived structure, ACLs,
embeddings or aggregates needs a token. That includes `GET /claims`,
`GET /claims/:id`, `GET /api/v1/claims`, `GET /agents`,
`GET /lineage/:claim_id`, `POST /api/v1/search/semantic`,
`GET /api/v1/query/rag`, `GET /api/v1/search/evidence`,
`GET /api/v1/admin/stats`, `GET /api/v1/themes/:id/embeddings`,
`GET /api/v1/events`, all `/api/v1/graph/*`, all `/frames/*`, all `/belief*`,
and every `/api/v1/perspectives*`, `/communities*`, `/contexts*`,
`/workflows*`, `/methods*` and `/tasks*` read.

A refused request carries an RFC 6750 challenge:

```
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer resource_metadata="https://<host>/.well-known/oauth-protected-resource", error="invalid_token"
```

**A token must carry a principal.** `oauth_clients.agent_id` is what the
JWT's `agent_id` claim is copied from. Every client issued a token gets an
agent identity at its first token, so on a database built by this tree's
code every client has one. `POST /api/v1/claims` and `POST /claims` refuse a
token with no `agent_id` (401 `invalid_token`), and the routes that take a
viewer (`ViewerExtractor`) refuse it with 401 `token carries no agent_id`.
Those refusals emit the structured tracing event
`visibility.viewer.rejected{reason="no_agent_id", route, client_id}`. If you
upgrade a database whose clients predate that, see
[section 13](#before-the-router-allowlist-every-active-client-needs-an-agent_id).

**Authentication in `GET /api/v1/openapi.json`.** The document (itself
anonymous, which is correct) declares a default security requirement,
`ed25519_signature`, so an operation with no `security(...)` of its own is
advertised as needing a token. An operation the router serves anonymously
(`/health`) says so with an explicit empty requirement. The unit test
`openapi::tests::every_documented_operation_declares_its_authentication`
holds every documented operation to the anonymous routes `routes/mod.rs`
registers. The document still lists only a subset of the routes (path
coverage is a separate open item), so a route missing from it is
undocumented, not anonymous.

### Routes that need more than a token

| Route | Needs | Failure |
|---|---|---|
| `GET /api/v1/admin/stats` | `claims:admin` | **403**, not 401. Its `webhooks.webhook_count` field is the cross-tenant count of `webhook_subscriptions`, so the whole aggregate is admin-only. |
| `GET /api/v1/claims/needing-embeddings` | `claims:admin`, and then a maintenance surface | **403** without the scope. With it, `501` MOVED naming `embed_backfill` (section 5). |
| `POST /api/v1/ingest/paper`, `POST /api/v1/ingest/paper-url` | `claims:admin` | **403**. With the scope, a `source` that is not an arXiv id or arXiv DOI is **400** and an unknown body field (such as the removed `output_dir`) is **422**, before any file is written. |
| `POST /api/v1/analyze/unconstrained` | `claims:admin` | **403**, checked before the body is parsed, so no provider call is made. |
| `POST /api/v1/groups`, `POST /api/v1/communities` | `groups:write` | 403 |
| `POST /api/v1/rulings/docket/:item_id/ruling` | `claims:write` **and** a registered human operator's own token | **403** for an agent client's token (even one naming the operator), a delegated run token, and a person not registered with `epigraph-operator register-human-operator`. The dossier route asks for `claims:write` only. |
| `POST`/`DELETE /api/v1/groups/:id/members`, `POST /api/v1/communities/:id/members` | `groups:admin` **and** live membership | 403 |
| `DELETE /api/v1/communities/:id/members/:perspective_id` | `groups:admin` **and** live membership, or the caller's own perspective | 403 |

`claims:admin` and `groups:admin` are in `ADMIN_ONLY_SCOPES` (with
`clients:admin`, `entity-types:write` and `instance:admin`). Admin-only
scopes are never in `read_only_scopes()`, the read-write role,
`AGENT_PROVISION_SCOPES` or `PUBLIC_CLIENT_READ_SCOPES`. So every
`epigraph-ro` token, every `epigraph-wo` token, every agent client
provisioned by `POST /api/v1/agents` and every dynamically registered public
client gets **403** on these routes.

`POST /api/v1/agents` registers an identity and provisions no login by
default. A client is created only when the request body sets `"login": true`:
ACTIVE with `AGENT_PROVISION_SCOPES` when the caller holds `claims:admin`,
otherwise PENDING with nothing granted, awaiting the same approval as a
`/oauth/register` agent client. Earlier servers gave every newly registered
agent an active client; those clients stay active after an upgrade until an
admin suspends them. On a find-hit (the key is already registered) the
response carries the existing agent's `orcid` and `ror_id` only for the agent
itself or a `claims:admin` caller. Point dashboards and monitoring at an
`epigraph-admin` token, or mint a dedicated client with exactly
`["claims:admin"]`. `groups:write` is in the read-write role, so `epigraph-wo`
can create a community or group.

Community routes cost the same as group routes because migration 068
projects every community onto a `groups` row, ID-preservingly. Creating a
community creates a group and installs the creator as its `role='admin'`
member. Adding a community member writes the same `group_memberships` row
`POST /api/v1/groups/:id/members` writes. **Expected consequence:** a
principal holding only `groups:write` can create a community and cannot then
add another perspective to it. The creator administers what it made by
construction, but populating it with others is admin-only.

The MCP tool `system_stats` is a different aggregate (corpus counts,
viewer-scoped, `claims:read`) from `GET /api/v1/admin/stats`. The
`require_signatures` field of the admin stats body keeps its name on the wire.

### `POST /api/v1/claims`: the raw claim write

This route is not the HTTP twin of MCP `submit_claim`. It writes what it is
given, and it skips two steps that the MCP submission tools (`submit_claim`,
`batch_submit_claims` and `memorize`) run before their claim write:

- **No novelty gate.** MCP suppresses a new claim whose embedding lies within
  `novelty_threshold` cosine distance of an existing claim, and returns that
  claim's id instead. This route inserts the near-duplicate. Its only dedup is
  exact, on `(content_hash, agent_id)`: a 409 by default, or the existing row
  with `if_not_exists: true`.
- **No calibrated truth seeding.** MCP seeds `truth_value` from `confidence`
  times the calibrated weight of the `evidence_type`, clamped to
  `[0.01, 0.99]`. This route stores `initial_truth` as given, or 0.5 when it
  is omitted, and applies no weight.

This split is intended: the gate and the seeding are MCP-side steps. A client
that wants either one calls MCP or applies it before posting.

### `POST /api/v1/claims/batch` (removed)

The route is no longer mounted (backlog b8f4cb10): a POST to it answers 405,
because the path now matches `/api/v1/claims/:id`, which takes no POST. Post
each claim to `POST /api/v1/claims` (with `if_not_exists: true` to make a
re-run safe), or use the MCP `batch_submit_claims` tool.

### `POST /api/v1/edges-staging/promote` (removed)

The route is no longer mounted (404), and migration 394 drops the
`edges_staging` table it read. Write an edge through `POST /api/v1/edges`.

### Absent, not blanked

A caller that cannot read a row gets an absence, never a placeholder: `404`
on HTTP `GET /claims/:id`, a not-found error from MCP `get_claim`, or
omission from a list. A placeholder body would confirm that a private claim
exists at that id. A client that pattern-matches on a `"[REDACTED]"` string
receives nothing.

### `POST /api/v1/hypothesis`

- **It requires a token bound to a principal.** It takes `ViewerExtractor`,
  which refuses a request with no `AuthContext`, and then one whose
  `agent_id` is `None` (`401`, `token carries no agent_id`). The remedy is to
  re-mint through `/oauth/token`.
- **Ownership comes from the token, not the body.** `claims.owner_group_id`
  for a hypothesis is derived from the authenticated principal, as in
  `routes/claims.rs::create_claim`.
- **A hypothesis is authored by its caller.** The body's `agent_id` is
  optional and defaults to the caller. It may name another agent only when
  the caller is the human operating that agent through a live binding (the
  rule `POST /api/v1/events` and `/api/v1/edges` apply); the
  row is then authored by the agent and owned by the operator's personal
  group. Any other `agent_id` is a `403` and nothing is written. The
  experiment routes are stricter: an experiment and its analysis are authored
  by the caller only.
- **The VOI score is scoped to the hypothesis's readers.** `voi.score`,
  `voi.neighbor_count`, `voi.avg_belief_gap` and `neighborhood_size`
  aggregate an embedding-neighbourhood scan of `claims`. The score is computed
  once, when the hypothesis is created, from the neighbours (and the edges that
  ground them) that the readers it is created for may read, and is kept in the
  claim's `properties->>'voi_score'`. A hypothesis created over HTTP is public,
  so public neighbours count. The `hypothesis create` command follows the same
  rule: `--public` counts public neighbours, `--group <uuid>` also counts that
  group's. `publicize_claims` and `share_claims_with_team` give the hypothesis
  other readers, so they remove the stored score in the same transaction.
- **The `hypothesis`, `experiment`, `protocol_gen` and `method_search` commands
  run as a named agent.** Each
  command needs `--agent-id <uuid>` (or `EPIGRAPH_AGENT_ID`) and exits 2
  without it. It connects with `DATABASE_URL`, which should be the application
  login, and states that agent on the connection, as the server does for a
  request: a hypothesis or experiment the agent may not read is reported as not
  found, and one it may read but not write is refused with nothing written.
  None of them uses the maintenance DSN. `experiment design --llm` and
  `experiment search-methods` run `protocol_gen` and `method_search` as the same
  agent, so those three are deployed together: an `experiment` of this version
  passes `--agent-id`, which an older `protocol_gen` or `method_search` refuses.
- **The protocol of a hypothesis that is not public needs a named file.**
  `protocol_gen` and `experiment design --llm` stop before the model call when
  such a hypothesis comes without `--output`. The file, and each folder made for
  it, is readable by its owner alone. `--overwrite` puts a new file in the place
  of the old one, so the run needs write access to the folder, and the new file
  belongs to the user who runs it. A link, or anything else that is not a
  regular file, is refused at that path. Install the two programs together: only
  `protocol_gen` decides whether its default path may be used.
- **`POST /api/v1/reasoning-traces` refuses inputs it cannot read** with `400`;
  it used to store the trace without them. `inputs` is a list of
  `{"type": "claim" | "evidence", "id": <uuid>}`; absent or null is none.
- **A measurement's `source` is a claim the hypothesis's readers may read.**
  `POST /api/v1/experiments/:eid/results/:rid/analyze` stores the measurements
  in evidence on the hypothesis. A `source` that is a claim id (bare or as
  `claim:<id>`, surrounding whitespace ignored) must therefore name a claim with
  grounded evidence that every reader of the hypothesis may read; any other id
  is the `400` of a missing one.

### MCP `get_recall_events` is self-scoped

`recall_events` rows are written with `visibility = 'group'` and owned by the
querying principal's personal group. An agent reads its own recall history
and nobody else's. The tool's `agent_id` filter works but is effectively
self-only. **There is no instance-wide audit view:**
`tools/viewer.rs::request_viewer` has no admin or bypass arm, so no
credential restores a cross-agent view of this table. If an operator needs
one, it has to be built.

One path writes instance-wide rows on purpose. The `epigraph-engine` library
recall has no principal at all, so there is no personal group to name, and
migration 062's `recall_events_group_needs_real_group` CHECK forbids a
sentinel. Rows from that path are `('public', world)` and can be identified
by `agent_id IS NULL`.

On a database upgraded from before this scoping, older `recall_events` rows
keep `visibility = 'public'`. Section 13 covers them.

### Metrics live on a separate internal listener

`/metrics` is **not on the application port**. A second listener serves it,
bound from `EPIGRAPH_METRICS_ADDR` (default `127.0.0.1:9090`). Point
Prometheus at that address:

```ini
# <your-api-unit>
Environment=EPIGRAPH_METRICS_ADDR=127.0.0.1:9090
```

Binding to loopback means a scraper must be on the host or in the same
network namespace. Widen it deliberately (for example `0.0.0.0:9090` inside a
private network) if yours is not. A bind failure on this listener logs an
error and lets the API keep serving, because losing metrics must not take the
API down. So check for the log line `Internal metrics listener started`
rather than assuming.

**If you run two instances side by side with `EPIGRAPH_PORT`, set
`EPIGRAPH_METRICS_ADDR` on the second one too** (for example
`127.0.0.1:0`). There is no per-instance default, so the second instance
tries to bind the same `127.0.0.1:9090`, fails, logs
`Failed to bind the internal metrics listener`, and serves the API with no
metrics. That is easy to miss precisely because the API itself is fine.

The listener is spawned before the TLS branch, so it works under both
`EPIGRAPH_TLS_CERT`/`EPIGRAPH_TLS_KEY` and plain HTTP.

The tenancy gauges on this listener (`epigraph_tenancy_undeclared_writes`
among them) are sampled every `EPIGRAPH_TENANCY_GAUGE_INTERVAL_SECS` (default
30). A failed sample is logged and retried, and the gauge goes stale rather
than reading zero.

### `EPIGRAPH_RESOURCE_METADATA_URL`

Defaults to `${EPIGRAPH_PUBLIC_BASE_URL}/.well-known/oauth-protected-resource`,
which is the document the API serves, so most deployments need nothing. Set
it only when the metadata document is served from a different host. A value
that is empty, contains non-ASCII bytes or a TAB, is not an absolute
`http://` / `https://` URL, or cannot go into an HTTP header (control
characters, an embedded newline) makes the process `exit(1)` at boot, rather
than silently dropping the challenge from every 401 or advertising one a
client cannot use. `epigraph-mcp`'s `--resource-metadata-url` (which also
reads this variable) applies the same rules.

### `EPIGRAPH_REQUIRE_SIGNATURES`

It gates **only** payload-level Ed25519 packet signatures on
`POST /api/v1/submit/packet` (`ApiConfig::require_packet_signatures`).
Transport authentication is OAuth2 Bearer, unconditionally. There is no
request-signing middleware and no `X-Signature` / `X-Public-Key` /
`X-Timestamp` headers. That middleware was the only writer of
`SecurityEvent::signature_verification` and `auth_attempt` rows into
`security_events`, so dashboards that read those two event types read empty.

### What webhooks see

This records the current coverage (backlog 5902eed5). It describes the code
as it stands; it is not a decision that it should stay this way.

Webhooks are fed by the API process's in-memory event bus
(`epigraph_events::EventBus`, `AppState::event_bus`), and
`start_webhook_dispatcher` is its only wired consumer. Three handlers publish
to it, and they are the whole list (`git grep -n '.publish(EpiGraphEvent'
crates/` finds no other production site):

| Handler | Route | Event |
|---|---|---|
| `routes/submit.rs::submit_packet` | `POST /api/v1/submit/packet` | `ClaimSubmitted` |
| `routes/versioning.rs::supersede_claim` | `POST /api/v1/claims/:id/supersede` | `ClaimSubmitted` (for the replacement claim) |
| `routes/challenge.rs::submit_challenge` | `POST /api/v1/claims/:id/challenge` | `ClaimChallenged` |

**Everything else publishes nothing**, so a subscriber does not hear about it:

* `POST /api/v1/claims` (with or without `if_not_exists`);
* every other HTTP write, for example edges, evidence, challenge resolution,
  duplicate marking, ingestion, and `POST /api/v1/events`
  (which writes the durable `events` table, not the bus);
* **every MCP tool**. `epigraph-mcp` has no event bus (only `epigraph-api`
  depends on `epigraph-events`), so a claim created, challenged or superseded
  through MCP never reaches a webhook;
* every CLI binary and background job.

The other `EpiGraphEvent` variants (`TruthUpdated`, `ClaimVerified`,
`BeliefUpdated`, `AgentCreated` and the rest) are not published in
production, so a subscription filtered to one of them receives nothing.

**Delivery is in-process and best-effort:**

* The publishing handlers discard the publish result (`let _ = ...publish`).
  A failed publish is not logged and does not fail the request.
* Each event is handed to `tokio::spawn` for delivery, and the request does
  not wait for it. Each subscription gets up to
  `WebhookDeliveryConfig::max_retries` retries (default 3) with exponential
  backoff, then a WARN `Webhook delivery failed`. Nothing records an
  undelivered event for a later attempt.
* Deliveries run concurrently and within limits (constants in
  `routes/webhooks.rs`): 32 at once, 4 at once for one principal, and 100
  queued or running for one principal. A delivery beyond the last is dropped
  with the same WARN. A principal may hold 20 active subscriptions; one more
  registration is refused with 409.
* Whether the subscriber may see the event, and whether the subscription still
  exists, is checked again just before every attempt.
* Nothing is durable. An event published just before the API process stops
  or restarts, including one still in its retry loop, is lost. The bus keeps
  the last 1000 events in memory (`EventBus::new(1000)`), but nothing replays
  them to webhooks, and they do not survive a restart either.
* Fan-out is filtered per subscriber: an event whose payload names a claim the
  subscription's owner cannot read is not delivered
  (`routes/webhooks.rs::retain_visible_subscriptions`).

`GET /api/v1/events` (and the MCP `list_events` tool) reads the durable
`events` table through `epigraph_db::EventRepository`, not the bus. It is a
separate feed, and an event in one is not implied to be in the other. A
subscriber that must not miss claims should reconcile against the API
rather than rely on webhooks alone.

To reconcile, page with the `after` cursor: start with `after=start` (the
whole log) or `after=now` (only what comes next), then pass each response's
`next_cursor`, an opaque string, back as `after`. Each event the caller may
read is served exactly once, even while others write, and the cursor can be
stored across a consumer's restart (not across a database restore, below).
Both surfaces also take `group_id` (one of the caller's own groups) to narrow to
events naming that group's readable claims.

* **`caught_up` says when to wait, not the page's length.** One page examines at
  most 2,000 events (`EventRepository::LOG_SCAN_BUDGET`), so with a filter that
  matches little a page can be short or empty long before the end. While
  `caught_up` is `false`, page again at once from `next_cursor`. When it is
  `true`, everything released so far has been read; newer events may still be
  waiting behind an open write transaction (next point).
* **An event passed over while hidden is not served later.** If the claim or
  edge it names becomes readable to the consumer after the cursor has passed,
  only a new pass from `after=start` delivers it.
* **A long write transaction delays the feed.** An event is served only once
  every older write transaction in the database CLUSTER (any database) has
  ended. If the feed stands still while events are written, look for the
  oldest one: `SELECT pid, datname, state, xact_start, backend_xid FROM
  pg_stat_activity WHERE backend_xid IS NOT NULL ORDER BY age(backend_xid)
  DESC LIMIT 5`, and `SELECT * FROM pg_prepared_xacts`.
* **A restore that loses commits voids every cursor.** After point-in-time
  recovery, an older backup, or failover to a standby that was behind, restart
  every consumer from `after=start` and drop repeats by event id. Do this even
  if no consumer reports an error: a cursor ahead of the log is refused only
  until the transaction counter catches up with it, and from then on it skips
  events silently. After a `pg_dump` is restored into a different cluster, also
  repair the rows as the header of `migrations/499_events_written_xact.sql`
  says, in the order the header of `docs/runbooks/499-undo.sql` gives: 538 is
  undone first and applied again last, with every binary stopped.

The older `(since, after_id)` cursor is not commit-ordered: an event that
commits after a later-started one can land behind a cursor that has already
moved past it. A consumer that stays on it re-reads 300 seconds
(`EVENTS_SINCE_OVERLAP_SECS`) behind its cursor and dedupes by event id. A
write transaction longer than that window can still be missed.

### Webhook egress guard

One shared module, `epigraph_jobs::egress`, decides whether a webhook
destination may be dialled: for `POST /api/v1/webhooks` and for the API's
delivery dispatcher. Webhooks are delivered only by that dispatcher; there is
no webhook job.

**Registration resolves the host, and refuses it if any answer is internal.**
`POST /api/v1/webhooks` validates the URL (scheme `http`/`https`, a parseable
URL that names a host). It resolves a host **name** once, through the
operating system's resolver, with a 5-second bound. It returns **400** when:

* **any** address in the answer is internal (see the range table below). A
  round-robin answer with one internal member is refused as a whole, because
  a client may try any member;
* the name **does not resolve**, returns no addresses, or times out. Nothing
  can be vetted, so nothing is stored. This includes a *transient* resolver
  failure, and the registering client should retry.

Both cases return the **same** body, naming only the host ("Webhook URL host
`<host>` is not an acceptable public destination"). The resolved address,
its range and the resolver's error text come from the server's resolver, not
from anything the caller supplied, so they are not returned: echoing them
would let any `webhooks:write` holder learn what internal-only names resolve
to. They are logged at WARN as
`Refusing webhook registration: target host failed egress vetting`, with the
caller's `agent_id`. **Operators:** a transient resolver failure looks like
any other refusal to the caller, so diagnose a burst of these 400s from that
log line, and check the API host's resolver before you suspect the caller.
A caller can still observe 201 versus 400 and how long the lookup took. That
cannot be removed without dropping the registration-time check, and it is
accepted.

IP-literal URLs are judged without resolution, and their refusal names the
literal, since it is the caller's own input. Names RFC 6761 reserves to
loopback (`localhost` and anything under `.localhost`) are refused.
Migration 085's `CHECK (btrim(url) <> '')` mirrors only the non-empty check;
the rest of the policy lives in the code.

**Every delivery re-vets.** Each delivery resolves the name, applies the same
policy, and refuses the send if any answer is internal. That is logged at
WARN as `Refusing webhook delivery to disallowed target URL` with
`attempts: 0` (nothing was dialled). A subscription that points at an
internal consumer is never delivered to, and the subscriber sees no error.
`bin/server.rs` re-hydrates the webhook store from `webhook_subscriptions` at
every boot, so this applies to every stored row.

Delivery then connects **only** to the addresses it vetted. The HTTP client
does not resolve the name a second time, so a record that changes between
the check and the send (DNS rebinding) is never consulted. `Host` and TLS SNI
stay the registered host's. All retries of one delivery reuse that one
resolution. A resolution failure is retried with the normal backoff, and
nothing is dialled until a resolution is vetted. Redirects are refused.

**Operator action when you upgrade from a build without this guard:** audit
`webhook_subscriptions` for active rows whose host is, or resolves to, an
internal address, and decide per row whether to re-point it at a public
endpoint or deactivate it. There is no allowlist override. An internal
consumer needs a public-facing endpoint.

**The refused ranges**, as literals and as resolved answers:

* loopback, link-local, RFC 1918 private, unspecified;
* IPv6 loopback, link-local and unique-local;
* **CGNAT `100.64.0.0/10`**, which overlay VPNs commonly use, so a consumer
  reached over such a network is refused;
* the **documentation** ranges (TEST-NET-1/2/3, `2001:db8::/32`);
* multicast, limited broadcast, `0.0.0.0/8`, `192.0.0.0/24`, benchmarking
  `198.18.0.0/15`, reserved `240.0.0.0/4`, IPv6 site-local `fec0::/10`, and
  the other IANA special-purpose blocks that are not globally reachable;
* every IPv6 form that **embeds** an internal IPv4 address. IPv4-mapped,
  IPv4-compatible, NAT64 `64:ff9b::/96` and 6to4 `2002::/16` are judged by the
  IPv4 address they carry. So a NAT64 or 6to4 form of a *public* address is
  still accepted; DNS64 synthesises these for ordinary names.

URL parsing is WHATWG (`url::Url`) everywhere, so userinfo tricks and
alternate numeric spellings of loopback are judged as the address they name.

**Webhook delivery ignores `HTTP_PROXY` / `HTTPS_PROXY`.** The API's delivery
client is built with `no_proxy()`, because a forward proxy resolves the
target name itself and would bypass the pinned addresses. **A deployment
that routes outbound webhook traffic through a proxy must allow direct egress
from the API process instead**, on the webhook ports its subscribers use.
Other outbound HTTP from the process is unaffected.

The dispatcher builds each request's client with
`epigraph_jobs::egress::pinned_client`, so it dials only the vetted addresses,
never resolves the name again (a fallback resolver refuses every other name),
and follows no redirects or proxies. Any future webhook sender must build its
client there too.

### Webhook signing secrets at rest (migration 408)

Each subscription's HMAC signing secret is stored as AES-256-GCM ciphertext
(`webhook_subscriptions.secret_ciphertext`, `secret_nonce`,
`secret_key_id`). The table has no plaintext column. The key is not in the
database. The API reads it once at boot from `EPIGRAPH_WEBHOOK_SECRET_KEY`
(32 bytes, standard base64) and its name from
`EPIGRAPH_WEBHOOK_SECRET_KEY_ID`:

```ini
EPIGRAPH_WEBHOOK_SECRET_KEY=<output of: openssl rand -base64 32>
EPIGRAPH_WEBHOOK_SECRET_KEY_ID=webhook-2026-01   # any non-blank name
```

* **Registration** seals the secret under the key, bound to the new
  subscription's id and the key id, before anything is stored. The plaintext
  is never stored, never logged and never returned. With no key configured,
  `POST /api/v1/webhooks` answers **503** and stores nothing.
* **Delivery** opens the sealed secret only to sign one payload. If the
  stored key id differs from the configured one, or the key does not open the
  ciphertext, or no key is configured, that subscription is not delivered to.
  The delivery is recorded as failed with `attempts: 0`, nothing is dialled,
  and an ERROR is logged on the `webhook.delivery.secret` target with the
  subscription id and the reason (key ids and lengths only, never the secret
  or the key).
* **Boot** logs `webhook secret key loaded` with the key id, or a WARN
  naming the variables when both are unset (the server boots without
  webhooks). A partial or malformed configuration refuses the boot (exit 1),
  naming the variable and never its value, so a typo cannot become a silent
  outage of every stored subscription.
* **One key, no rotation.** There is no keyring. Changing the key bytes or the
  key id, or losing the key, makes every stored subscription undeliverable
  until its owner registers it again. Keep the key with the other server
  secrets, and back it up: without it the stored secrets cannot be recovered.

**Upgrading to migration 408.** The migration refuses (`webhook_subscriptions
has rows: re-encrypt them before dropping plaintext (ec302794)`) while the
table has any row, because SQL cannot encrypt without the key and dropping
the plaintext column would destroy those secrets. Before you apply it:

1. Measure: `SELECT count(*) FROM webhook_subscriptions;`.
2. If it is not zero, the table must be emptied before 408 runs. The shipped
   path is to delete those rows and have their owners register again after
   the upgrade (each owner registers with its own secret; the server never
   held a way to tell them a new one). Carrying the existing secrets over
   instead (export them, empty the table, migrate, then seal each one through
   `WebhookSecretKey::seal`) needs a re-seal tool this release does not
   ship: the AAD binds a domain tag, the subscription id and the key id, so a
   generic AES-GCM tool produces rows that never open. Which of the two to do
   is an operator decision.
3. Set both variables on the API, then migrate, then deploy the binary.

The rollback, `docs/runbooks/408-undo.sql`, is valid only while the table is
empty (it refuses otherwise): it cannot turn ciphertext back into the
plaintext a pre-408 binary reads.

### Tokens for the in-repo Python helpers

`scripts/_api_client.py::EpiGraphClient` never signs a token itself. It uses
`EPIGRAPH_TOKEN` as given, or else exchanges `EPIGRAPH_SERVICE_CLIENT_ID` and
`EPIGRAPH_SERVICE_SECRET` at `EPIGRAPH_OAUTH_TOKEN_URL` (default
`<API base>/oauth/token`) with the `client_credentials` grant, the same
resolution as `decompose_claims`. The server then decides the token's scopes
(the request intersected with the client's grants) and its `agent_id` (the
client's own agent). An `EPIGRAPH_TOKEN` is first sent to the API's
`/oauth/introspect` (`<API base>/oauth/introspect`, JSON body). The client
**exits at construction**, rather than dying on a 401 or 403 partway through a
run, when it has neither credential, when the token endpoint refuses, when the
token's scopes miss one the job requests (the exchange's granted scopes, or the
introspected scopes of `EPIGRAPH_TOKEN`), or when introspection says the token
is not active or cannot be reached. An elevated token carrying `platform:admin`
counts as holding the `*:admin` scopes, as the server does. The check reads
only the token: a scope the server's admin-scope switch or a delegation ceiling
withholds still fails at the request that needs it. Neither request follows a
redirect, because both carry a credential in the body (the token, or the
client secret), which an HTTP client re-sends to the redirect's target
whatever its host: a 3xx from either endpoint exits, so point
`EPIGRAPH_API_BASE` and `EPIGRAPH_OAUTH_TOKEN_URL` at the final URL (for
example `https://`, not an `http://` that a proxy upgrades). A job that
had both `EPIGRAPH_TOKEN` and `EPIGRAPH_JWT_SECRET` set used to ignore the
token and sign its own; it now runs on the token. That covers `anchor_papers_to_themes.py`, `classify_paper_document_type.py`,
`update_theme_workflow_steps.py` and `lib/nli_stance.py`.
`EPIGRAPH_JWT_SECRET` and `EPIGRAPH_AGENT_ID` are no longer read: an earlier
helper signed HS256 tokens from the server's secret with any scope and
`agent_id`, which made every script holding the secret a universal principal.

`python3 scripts/_api_client.py <scope>...` prints a `client_credentials`
token for the scripts below.

`scripts/reconcile_backlog_labels.py` (the daily reconciler named in
`CLAUDE.md`), `scripts/cleanup_backlog_labels.py` and
`scripts/maintain_themes.py` **exit** when `EPIGRAPH_TOKEN` is unset. The
`dekg` CLI requires `--token` / `EPIGRAPH_TOKEN`.

## 8. OAuth clients, scopes and refresh tokens

### `bootstrap_clients` and the canonical scopes

`bootstrap_clients` provisions `epigraph-admin`, `epigraph-ro` and
`epigraph-wo` (section 2, step 6). It is convergent: an existing canonical
client has its `allowed_scopes` and `granted_scopes` rewritten to
`scopes_for(<name>)` and is reported `EXISTS: … scopes=RECONCILED`.
Non-canonical clients are untouched.

Each canonical name must lead to exactly one approved service client, which is
then reconciled by its row id. Any other unrevoked `oauth_clients` row under
the name (a second row, another client type, a registration still pending)
makes the run refuse, list the rows and write nothing for all three names: end
the rows that are not the canonical client with `epigraph-operator
revoke-client`, then re-run. A canonical client an operator suspended is
reconciled and stays suspended (`status=suspended`); one an operator revoked
is reported (`status=revoked`) and neither rewritten nor replaced.

The three clients are written in one transaction. When the run fails, none was
created and no secret was lost: fix the cause and re-run.

The three names are reserved: `POST /oauth/register` answers 400 for them (any
case, surrounding spaces ignored), `POST /api/v1/agents` refuses one as the
display name of an agent with a login, and an external sign-in whose display
name is one of them stores its client under the email instead.

Scopes are persisted per client at registration, so when a release adds a
canonical scope (for example `groups:write` and `groups:admin`, which the
group routes check), clients bootstrapped before it keep their old arrays and
get 403 until you re-run `bootstrap_clients`. No migration can fix that: the
rows are data, not schema.

```bash
MAINTENANCE_DATABASE_URL='<maintenance DSN>' DATABASE_URL='<application DSN>' \
  ./target/release/bootstrap_clients \
    --legal-entity-name "<same as before>" --legal-contact-email "<same as before>"
```

A refresh never adds a scope to a refresh-token chain (migration 140, below).
So a consumer that only refreshes does not pick up a newly added canonical
scope: it needs a fresh `client_credentials` grant or, for a human connector,
a re-authorization. Externally provisioned humans get their scopes from
`default_scopes` in `providers.toml`. `groups:manage` never existed; the
scope is `groups:write` (see `providers.toml.example`).

**`client_credentials` issues no refresh token** (RFC 6749 section 4.4.3,
backlog f78376c5). An agent or service client re-runs `client_credentials`
for each new access token; the token response carries no `refresh_token`
key and the grant stores no `refresh_tokens` row. No migration; any deploy
order. A chain an older binary minted on this grant keeps rotating on the
refresh grant until it expires or is revoked, so revoking those chains is a
separate, audited data repair (dry run first). Authorization-code (human
connector) and external-provider chains are unchanged.

**Retired scopes.** `claims:challenge`, `claims:delete`, `evidence:read`,
`ingest:write` and `policy:challenge` are checked by no route, middleware or
MCP gate, and are no longer issued (`canonical_scopes::RETIRED_SCOPES`): they
are in no canonical role, registration set, delegated ceiling or
`scopes_supported`, and no grant mints them. Nothing a holder could do
changes. A client, refresh chain or token that already carries one keeps
working: the held scope is ignored (a delegated run token carrying one is not
refused by the delegated ceiling), and a request that names one (refresh,
`client_credentials`, token exchange, run token, authorize) drops it. A
request naming ONLY retired scopes means "as granted" where the answer is
bounded by the requester's own grant (refresh, `client_credentials`, token
exchange), instead of `invalid_scope`. Where the token or consent is for
someone else it is never widened: a run token request naming only retired
scopes is refused `invalid_scope` (`no_scope`), as one naming only ungranted
scopes is, and an authorize request naming only retired scopes puts no scope
to the person for consent. Optional tidying, in any order after the deploy: re-run
`bootstrap_clients` (the canonical clients converge onto the new sets), and
remove the five from `default_scopes` in `providers.toml` (they are not
granted even if listed; provisioning logs a warning naming them).

### `EPIGRAPH_ENV` and the identity allowlist

Unset `EPIGRAPH_ENV` counts as production. With a provider whose
`allowed_emails` and `allowed_domains` are both empty, `auto_provision = true`,
and no `EPIGRAPH_ALLOW_ALL_IDENTITIES=true`, the server **refuses to boot**.
`provision_external_user_client` and the refresh-token gate deny by default,
so an instance that booted in that posture would 403 every provisioned
identity at its next refresh, with nothing in the logs naming the cause. The
boot refusal is how you find out. Choose one:

* populate `allowed_emails` / `allowed_domains` in `providers.toml`
  (recommended);
* or set `EPIGRAPH_ALLOW_ALL_IDENTITIES=true`, to declare that any identity
  the provider authenticates may have an account here;
* dev and CI only: set `EPIGRAPH_ENV` to `development` / `dev` / `test` /
  `testing` / `local` / `ci` to downgrade the abort to a warning.

External clients are re-checked against the allowlist on **refresh** too, so
removing an address stops that client renewing.

### Claim acts: `supersede` and `mark_duplicate` need `claims:write`

A supersede or a dedup is the CALLER's act, its own write to its own claim.
Only the cascade after it is administrative.

| Surface | Scope |
|---|---|
| MCP `supersede_claim`, `mark_duplicate` | `claims:write` + the rule below |
| `POST /api/v1/claims/:id/supersede` | `claims:write` + the rule below |
| `POST /api/v1/claims/:id/dedup` | `claims:write` + the rule below |

The per-claim rule, shared by both transports (`epigraph_auth::claim_act`):
the caller may perform the act when its viewer **writes the group that owns
the claim** (live `admin` or `writer` membership), or when it holds
**`claims:admin`** (any claim it can read). For a dedup, the **canonical** is
judged by the same rule as the duplicate: the cascade re-points other
writers' edges and BBAs onto it, so a `claims:write` caller may only choose a
canonical it could write.

* **Authorship alone admits nothing.** An author whose membership in the
  owning group was revoked, or downgraded to `reader`, cannot retire or
  rewrite that claim at `claims:write`. The non-admin rule is exactly
  `claims_tenancy`'s `WITH CHECK`, so the code refuses by name what the
  database would refuse anyway.
* MCP's operator-link arm does not admit a claim act.
  `resolve_backlog_item` and `patch_claim` keep it. Claims an operated agent
  submits after its operator link are owned by the operator's personal
  group, which the operator writes, so the operator is admitted by the rule
  above on its own stamp. Claims still owned by the agent's own personal
  group (written before the link, or by a write path that does not re-own)
  are NOT: the operator needs `claims:admin` for those, or must first move
  them with `epigraph-operator reown-claims`.

**Which claims that reaches.** A claim written through an MCP server is
authored by that server's signer agent and owned by the signer's group, not
by the human behind the OAuth token. For such a claim, a `claims:write`
caller is admitted only if it writes the signer's group, so retiring it over
OAuth otherwise needs `claims:admin`. Before you withdraw an administrative
grant from a human client, check which groups own the claims that human
retires, and whether the human writes them.

* A claim the caller cannot read answers exactly like a missing one (HTTP
  `404`; MCP `claim <id> not found`). For a dedup this holds for the
  duplicate AND the canonical.
* A claim the caller can read but may not retire (or a canonical it may not
  choose) is refused by name: HTTP `403` with
  `{"error": "not_owner", "rule": "not_claim_writer", "claim_id": ..., "retryable": false}`,
  with `claim_id` naming the refused claim. MCP gives `-32600` with the same
  keys in `data`. Nothing is written.
* The act runs on a transaction stamped with the CALLER's own authority, the
  one the authority read ran on. The single exception is over MCP: a
  `claims:admin` caller on a claim it does not write acts with the MCP server
  agent's stamp, but only while the token's client record still grants it
  `claims:admin` (`ADM02`, below). No other admission borrows the server
  agent's stamp. Once the operator binding is armed, the borrowed act is
  bound on the CALLER (migration 389): an admin bound to no human is refused
  (`OPL01`). Since migration 439 the borrow is RECORDED (the server agent must
  be the registered 'mcp-server' system agent, the grant is re-checked, and one
  `security_events` row 'claims.admin_borrow' is written for every borrowed
  claim, an un-mark's on the transaction it commits on), the act's
  `marked_by` and cascade rows name the admin, and the recorded
  admin is credited with the successor across humans: its own writer scope is
  not checked. Since migration 440 that record is the only thing that names the
  caller to the database, `claims.retired_by` and the act edge included: with
  no record the act is the server agent's own, and one that credits anyone else
  is refused. Over HTTP the database still decides a `claims:admin` write,
  so an admin whose stamp cannot write the row's group is refused (`403`,
  nothing written) on an application-role deployment.
* The cascade is reported `{"status": "deferred"}` and applied by the replay
  timer on the maintenance DSN (section 5).

A token holding `claims:admin` WITHOUT `claims:write` does not reach these
two acts. An administrative client should hold both, as `epigraph-admin`
does.

### `epigraph-operator grant-client-scope` / `revoke-client-scope`

```
EPIGRAPH_OPERATOR_MAINTENANCE_DSN=... \
  epigraph-operator grant-client-scope <oauth_clients.id> <scope> --dry-run
EPIGRAPH_OPERATOR_MAINTENANCE_DSN=... \
  epigraph-operator grant-client-scope <oauth_clients.id> <scope> --apply --reason "..."
```

The audited way for an operator to give a HUMAN's own client an admin-only
scope, instead of a raw `UPDATE oauth_clients`:

* maintenance DSN only: the dedicated variable, with no fallback to
  `DATABASE_URL` or `MAINTENANCE_DATABASE_URL`, and a login outside
  `epigraph_maintenance` is refused;
* scopes from `ADMIN_ONLY_SCOPES` only, checked before connecting;
* `client_type = 'human'` only. Service clients (`bootstrap_clients`) and
  agent clients (the approval path) are refused;
* a GRANT only to a client whose `status` is `active` (a revoked, suspended
  or pending client would carry the scope once reactivated or approved). A
  revoke works on any status. Every run prints the status;
* the scope is added to, or removed from, BOTH `allowed_scopes` and
  `granted_scopes`, and every other element of each array is kept in order;
* idempotent. Exactly one of `--dry-run` / `--apply` is required;
* every `--apply` writes one `security_events` row
  (`oauth.client_scope_granted` / `oauth.client_scope_revoked`, with
  `agent_id` = the client's agent). Its `details` hold the operator, the
  client (with its status), the scope, `changed`, and both arrays before and
  after.
  * The operator is recorded as several facts, none of them an identity on
    its own: the database login (`session_user`); the process's REAL uid and
    its passwd name (the first field of the `Uid:` line in
    `/proc/self/status`, from the kernel); its audit login uid and passwd
    name (`/proc/self/loginuid`, which `sudo` does not change; `null` where
    the kernel has none); the connection's client address (also the row's
    `ip_address`) and `application_name`; and `os_user` from
    `SUDO_USER`/`USER`/`LOGNAME`, which is advisory (`os_user_source` says
    so: anyone can set it).
  * Run the binary directly as yourself. Under `sudo -u` the real uid names
    the target account, and only the login uid still names you. A shared
    maintenance login names no person; a per-operator login does.
  * A no-op `--apply` is recorded too (`changed: false`), which is how a
    grant made some other way is ratified. A dry run writes nothing.

**A human's agents carry at most that human's scopes.** Agents acting through
the human's OAuth client hold what the human CONSENTED to, narrowed to what
the client is still granted. The refresh grant issues the refresh token's own
scopes intersected with `granted_scopes`, and never widens them (RFC 6749
section 6). A grant made here therefore does NOT reach an existing connector
at its next refresh: the human must re-authorize it (a new
authorization-code grant, for example by reconnecting the connector) so the
consent can include the new scope. A revocation does take effect at the next
refresh. An access token minted before it keeps the scope until it expires,
except on the paths that re-read the grant on every call: the audited admin
writes (migrations 111 and 112) and the MCP server-stamp borrow below.

While the admin-scope switch is armed (migration 128), `grant-client-scope`
refuses; `revoke-client-scope` still works.

### `epigraph-operator grant-authority-scope` / `revoke-authority-scope`

```
EPIGRAPH_OPERATOR_MAINTENANCE_DSN=... \
  epigraph-operator grant-authority-scope --client <oauth_clients.id> --scope groups:authority --reason "..."
EPIGRAPH_OPERATOR_MAINTENANCE_DSN=... \
  epigraph-operator grant-authority-scope --client <oauth_clients.id> --scope groups:authority --reason "..." --apply
```

The audited way to give an ACTIVE client `groups:authority`, the scope of the
team-authority read (`GET /api/v1/groups/:id/authority/:agent_id`, migration
431). It is in no canonical role and not in `scopes_supported`, so nothing
hands it out by itself; a new client can also be approved with it
(`approve-client`).

* `groups:authority` only. Every other scope is refused by name, before
  connecting;
* a GRANT needs an `active` `service` or `human` client; an `agent` client is
  refused. A revoke works on any kind and any status (`approve-client` can
  have given an `agent` client the scope);
* the scope is added to, or removed from, BOTH `allowed_scopes` and
  `granted_scopes`, and every other element of each array is kept in order;
* a dry run unless `--apply`. Each change writes one `security_events` row
  (`oauth.client_scope_granted` / `oauth.client_scope_revoked`, with the same
  `details` as `grant-client-scope`). A repeat prints `UNCHANGED`, changes
  nothing and records nothing;
* the admin-scope switch (migration 128) does not concern it: the scope is
  not admin-only.

**The scope alone answers nothing.** The database answers a registered reader
or a live admin of the group asked about; everyone else gets `403` and an
audited refusal.

**Before deploying a host build that calls the team-authority read**, its
resolver's service client needs both, in this order:

1. `grant-authority-scope` (above, with `--apply`).
2. One token mint by that client, if it has never minted: registration pins
   the agent its first mint creates.
3. `epigraph-operator register-team-authority-reader --client
   <oauth_clients.id> --reason "..." --apply`.
4. A fresh token. One minted before step 1 does not carry the scope. A client
   that names scopes in its token request must name `groups:authority` too.

Without them the read answers `403` and such a host refuses every item whose
writer it cannot verify.

Limits:

* A human's existing refresh chain does not gain the scope: the person signs
  in again, as for `grant-client-scope` above, through a client that names no
  scopes or names `groups:authority`. The scope is not advertised, so a client
  that requests the advertised list never receives it.
* After a revoke, an access token already minted keeps the scope until it
  expires. To stop a registered reader at once, use
  `revoke-team-authority-reader` (final for that client) or `suspend-client`:
  the database checks both on every read.
* `bootstrap_clients` resets a canonical client's scopes to its role's, so a
  grant on one lasts until its next run (the verb warns). Use a client of its
  own.

### The MCP server-stamp borrow re-checks the live grant (`ADM02`)

The borrow above (MCP `supersede_claim` / `mark_duplicate` by a
`claims:admin` caller on a claim it does not write, acting with the MCP
server agent's stamp) does not trust the token's `claims:admin` scope alone.
MCP verifies a token's signature and expiry, but not its revocation. So on
every such call the server also requires the token's client record to grant
the scope live, with the same predicate the audited admin paths
(`patch_claim`'s admin write, migration 111, and the admin audit write, 112)
apply:

* an `oauth_clients` row whose `id` is the token's client id,
* whose `agent_id` is the token's agent principal (a token with no agent
  principal is refused before the grant is read),
* whose `status` is `active`,
* and whose `granted_scopes` contains `claims:admin`.

Otherwise the call is refused with `ADM02` wording (MCP invalid-request; the
message names the caller agent and the client record), and nothing is
written: the claim stays current, with no successor and no deferred cascade.
Calls on a claim the caller writes itself never borrow and are unaffected.

Callers this refuses:

* a client whose `claims:admin` was revoked (`revoke-client-scope`), or whose
  status is no longer `active`, while an access token minted before that is
  still unexpired: refused at once, not at expiry;
* a **hand-minted** admin token (signed outside the token endpoint), whose
  client id names no `oauth_clients` row, a row for a different agent, or a
  row without the grant: refused on every such call, however long it lives;
* the injected context of an `--allow-unauthenticated-http` listener, which
  has no client record.

List the admin tokens your MCP clients use and confirm each came from the
token endpoint, for a client that holds the grant.

**How to restore the borrow for a caller that should have it.**

* A human's own client: grant it through `grant-client-scope`, as yourself,
  on the maintenance DSN:

  ```
  EPIGRAPH_OPERATOR_MAINTENANCE_DSN=... \
    epigraph-operator grant-client-scope <oauth_clients.id> claims:admin --dry-run
  EPIGRAPH_OPERATOR_MAINTENANCE_DSN=... \
    epigraph-operator grant-client-scope <oauth_clients.id> claims:admin --apply --reason "..."
  ```

  The command grants only to an `active` human client, so a revoked or
  suspended client must be reactivated first, through whatever reviewed path
  the deployment uses. From migration 122 on, that path is a privileged
  (maintenance or admin) session: an application-role session is refused
  (`42501`) for a client that is `suspended` or `revoked`. Because the check
  is live, a token that already carries `claims:admin` in its scope lands
  again as soon as the grant is applied. A token minted without the scope
  never gains it by refreshing, so the human must re-authorize the connector
  before it reaches the borrow at all.
* A hand-minted token cannot be re-granted: there is no client row, or no
  row for its agent, to grant. Replace it with a token the token endpoint
  issues to a client that holds the grant, then grant that client as above if
  it is a human's.
* The command refuses `service` and `agent` clients. A service client's
  scopes are defined by `bootstrap_clients`, and an agent client's by the
  approval path. Do not work around either with a raw `UPDATE oauth_clients`;
  that is the unaudited path this command replaces.

### Approving, suspending and revoking clients

**Client approval is a maintenance act (migration 188).** The application
role cannot EXECUTE `epigraph_oauth_client_approve`.
`POST /api/v1/admin/clients/:id/approve` answers `501` MOVED on a request
unit, whether or not 188 is applied. A maintenance session calls
`public.epigraph_oauth_client_approve(uuid, text[], uuid, uuid)` (migration
348; the last argument is the client's owner) directly, or runs
`epigraph-operator approve-client`. An `agent` client is approved only with
its owner named: `/oauth/register` gives a self-registered agent no owner
(before 348 it took the oldest active human client), 348's definer refuses an
agent approval without one (`22004`), and 348's `agents_must_have_owner`
refuses an active agent with none (`23514`), so 118's three-argument
`epigraph_oauth_client_approve(uuid, text[], uuid)` can no longer activate an
ownerless agent. 348 also clears the guessed owner of every pending agent
`/oauth/register` wrote before it. Approve agents with the four-argument form
only: on an agent that has an owner, the three-argument form keeps that owner
without anyone naming it. The four-argument form refuses an owner for a
non-agent client (`22023`). While
the admin-scope switch is armed, or when it cannot be read, approval refuses
an admin-only scope and never grants `platform:admin`. Registration
(`POST /oauth/register`) grants a fixed set whatever it is asked, and refuses
(400) a request that names an admin-only scope while the switch is armed.

`epigraph-operator suspend-client --client <oauth_clients.id> --reason <text> --apply`
sets `suspended`, revokes every live refresh chain and writes one
`oauth.client_suspended` audit row, in one transaction. `revoke-client` does
the same with the final status `revoked` (`oauth.client_revoked`).
Already-minted access tokens stay valid until they expire, and both verbs
print when that is. Both are idempotent. `suspend-client` refuses a revoked
client.

**Changing the owner of an active agent client.** `approve-client` names the
owner of a pending agent. For an agent client that is already active:

1. Find the candidates, on the maintenance DSN (read-only):

   ```sql
   SELECT c.id, c.client_id, c.client_name, c.created_at,
          a.created_at AS agent_created_at,
          CASE WHEN c.agent_id IS NULL OR a.key_kind = 'derived'
               THEN 'self-registered' ELSE 'created with an owner' END AS origin,
          EXISTS (SELECT 1 FROM security_events e
                   WHERE (e.event_type = 'oauth.client_approved'
                          AND e.details ->> 'migration' = '348'
                          AND e.details ->> 'oauth_client_id' = c.id::text
                          AND e.details ->> 'owner_id' = c.owner_id::text)
                      OR (e.event_type = 'oauth.client_owners_changed'
                          AND e.details -> 'clients'
                              @> jsonb_build_array(jsonb_build_object(
                                     'client', c.id, 'owner_after', c.owner_id)))
                 ) AS owner_named,
          c.owner_id, o.client_name AS owner_name, o.client_type AS owner_type
     FROM oauth_clients c
     LEFT JOIN agents a ON a.id = c.agent_id
     LEFT JOIN oauth_clients o ON o.id = c.owner_id
    WHERE c.client_type = 'agent' AND c.status = 'active'
    ORDER BY origin, c.created_at;
   ```

   `origin` is migration 348's test. Nobody chose the first owner of a
   `self-registered` client; `owner_named` is true when an operator named the
   owner it has now, so a reversal that puts the first owner back makes it
   false again. A client `created with an owner` was given its creator on
   purpose, with one exception: a self-registered client whose key an agent
   row already held is linked to that row and reads the same. Check those one
   by one: an `agent_created_at` well before the client's `created_at` is a
   hint of the exception, not proof.
2. `epigraph-operator reown-oauth-clients --clients-file <file> --owner <oauth_clients.id> --reason <text>`
   (dry run). The file holds `oauth_clients.id`s, one per line. The new owner
   follows approval's rule: another, existing, `active` client. Every changed
   client is printed with its origin, its creation time, and its old and new
   owner; when the new owner is an agent, its own owner is printed too. An id
   that is unknown, not an agent, not active or the owner itself is `REFUSED`,
   and so is one the new owner itself answers to, directly or through other
   owners (an ownership cycle). The run then writes nothing (exit 3).
3. `umask 077`, then the same with
   `--apply --confirm-count <N> --confirm-plan <digest> --manifest-out <new file>`,
   both values from the dry run. The digest covers every old and new owner, so
   an owner changed since the dry run stops the apply. It is one transaction
   with one `oauth.client_owners_changed` audit row. Keep the manifest: it is
   the undo.
4. Wait out the agents' access-token lifetime (15 minutes), counted from when
   the apply returned: a token minted while it ran can still name the old
   owner. An access token
   carries the owner it was minted with, and the verb revokes nothing, so a
   token minted before the commit names the old owner until it expires. So does
   a token exchanged from it, which expires no later. Every other later mint
   or refresh names the new one. To end one token sooner, POST it to
   `/oauth/revoke`; `suspend-client` does not end an access token already
   minted. Records already written keep the owner they were written with.

To undo it: `reown-oauth-clients --reverse --manifest <file> --reason <text> [--apply]`.
A client is `HELD` (exit 3), and the others are restored, when its owner
changed again since, its old owner is no longer active, or restoring it would
leave an ownership cycle. Each line gives the client's status now: a client
revoked since is restored too. The audit row names the run it reverses.

**Retyping software agents stored as `human` (backlog 9d4673a0).** `human` is
the default of `agents.agent_type`, and the API, the MCP server and the
operator's own creator name the type of each software agent they create. For a
row written before they did, `retype-agents` stores it:

1. List the candidates, with what an operator can judge them by:

   ```sql
   SELECT a.id, a.display_name, a.key_kind, a.labels, a.created_at
     FROM agents a
    WHERE a.agent_type = 'human'
      AND NOT EXISTS (SELECT 1 FROM human_operators h WHERE h.agent_id = a.id)
      AND NOT EXISTS (SELECT 1 FROM oauth_clients c
                       WHERE c.client_type = 'human'
                         AND (c.agent_id = a.id
                              OR a.public_key = uuid_send(c.id) || uuid_send(c.id)))
      AND NOT ('oauth-principal' = ANY (COALESCE(a.labels, '{}'::text[])))
      AND NOT EXISTS (SELECT 1 FROM operator_links l WHERE l.operator_id = a.id)
      AND a.orcid IS NULL
      AND NOT EXISTS (SELECT 1 FROM edges e
                       WHERE e.source_id = a.id AND e.source_type = 'agent'
                         AND e.target_type = 'paper'
                         AND lower(e.relationship) = 'authored')
      AND NOT EXISTS (SELECT 1 FROM agent_merges m WHERE m.merged_agent_id = a.id)
      AND (a.properties ? 'llm_model' OR NOT epigraph_is_legacy_fleet_parent(a.id))
    ORDER BY a.created_at;
   ```

   It leaves out every row the verb refuses. People can still be among the
   rest: a person need not have any of these records. Take only
   the rows you know are software, one list per type.
2. `epigraph-operator retype-agents --agents-file <file> --to llm|software_agent --reason <text>`
   (dry run). It refuses an agent that any record says is a person, and one
   typed anything but `human`; the run then writes nothing (exit 3). Read every
   `AGENT` line. For one marked `LEGACY-PARENT`, record its legacy successions
   first (`epigraph_record_legacy_succession`): that asks for the `human`
   default. A legacy parent whose properties name no `llm_model` is refused,
   because no later registration could name it as its parent.
3. `umask 077`, then the same with
   `--apply --confirm-count <N> --confirm-plan <digest> --manifest-out <new file>`,
   both values from the dry run. One transaction, one `agent.types_changed`
   audit row. Keep the manifest: it is the undo.

To undo it: `retype-agents --reverse --manifest <file> --reason <text> [--apply]`.
An agent whose row changed since, by a newer run or any other write, or that is
attached to a role is `HELD` with the reason and left alone (exit 3); the others
are restored. A manifest whose run is not on record is refused.

`epigraph-operator list-dcr-clients [--older-than-hours 24]` lists every
dynamically registered (RFC 7591) client with its authorization-code count.
`sweep-dcr-clients [--older-than-hours 24] [--reason <text>] --apply` revokes
those that never completed an authorization and are older than the floor,
with one audit row per client.

**Write-scope re-provision (migration 362): a GATE for the MCP scope remap.**
The remap that moves the MCP edge writers to `edges:write` and the evidence
writers to `evidence:write` (backlog c2dbcf27) must not deploy until this verb
has run on the target database. Before it, those writers need only
`claims:write`, and many writing clients and their live refresh chains hold
neither new scope. A grant on the client alone would not reach a connected
agent, because the refresh grant issues the chain's stored scopes narrowed to
the client's grant. In order:

1. Migrate to 362 and install the `epigraph-operator` that has the verb.
2. `epigraph-operator reprovision-write-scopes --reason <text>` (dry run):
   one `CLIENT` line per active `claims:write` client it would change, one
   `CHAIN` line per live refresh family, and the totals. Compare them with a
   census of the same predicate. The dry run runs the real statements and
   rolls them back. Until then it holds row locks on every candidate client
   and on each live refresh token it would widen. A refresh of one of those
   tokens, and any change to a candidate client's scopes or status, waits
   for it. Other new tokens for those clients (a refresh of another chain, a
   client_credentials mint, an authorization-code exchange) do not wait: the
   client rows are locked `FOR NO KEY UPDATE`, which the refresh-token
   foreign key's lock does not conflict with. `--apply` holds the same locks
   until it commits. Run both off-peak. A run that waits more than 5 seconds
   for a row another transaction holds fails with a lock timeout and writes
   nothing; re-run it.
3. `... --reason <text> --apply --confirm-count <N from step 2>
   --manifest-out <new file>`. A different count rolls back everything. Keep
   the manifest: it is the undo.
4. Run the dry run again; it must report `0 client(s)`. A rotation in flight
   during step 3 can mint a successor the run did not see. Re-run step 3 for
   any that remain.
5. Wait out the longest access-token lifetime (1 hour for human and service
   clients, 15 minutes for agents; `access_token_ttl` in
   `epigraph-api/src/oauth/token.rs`) after the last `--apply`. An access
   token minted before the run keeps its old scopes until it expires. Under
   the remap the MCP server answers its call with a JSON-RPC error
   (`Forbidden: tool '...' requires scope '...'`), which a client does not
   usually answer by refreshing.
6. Check that every path that creates a NEW writing client also grants both
   scopes. The agent provisioning set already does. A human's per-user
   client takes the provider's `default_scopes` from the deployment's
   provider configuration: if those list `claims:write`, add `edges:write`
   and `evidence:write`, or clients created after step 4 are cut off.
7. Within the 30 minutes before the remap is deployed, and after the wait in
   step 5, run the dry run once more. It must report `0 client(s)`: that is
   the pre-deploy scope check, and a pass older than 30 minutes does not
   count; run it again. Step 4 can pass while a client or chain without the
   new scopes is still to come. An authorization started before step 3 keeps
   the client's scopes as they were when its consent page opened (the
   authorize session lasts 10 minutes, its code 60 seconds), so its exchange
   after step 4 mints such a chain; the step 5 wait outlasts it. A pending
   client approved with `claims:write` after step 3 may lack both scopes, and
   a suspended client reinstated after step 3 was never re-provisioned. If
   any client remains, re-run step 3 for it, then repeat steps 5 and 7.
8. Only then deploy the remap: the API before or with the MCP server. The
   protected-resource document (`/.well-known/oauth-protected-resource`)
   comes from the API and lists `edges:write` and `evidence:write` from this
   version on. A connector that authorized for the scopes of the older
   document gets a refresh chain with neither, which the check lists while
   the chain is live.
9. Run the dry run once more after the deploy. A client or chain it lists
   appeared in between: re-run step 3 for it. Its current access token keeps
   the old scopes until it expires (step 5).

Two kinds of caller the check does not see. A client that names a fixed
`scope` list when it asks for a token gets only that list: add both scopes to
it, and keep `claims:write`, which three kinds of call need as well:
`link_hierarchical` and `link_alternative` with a workflow at either end
(refused without it); closing an edge with a workflow at either end, by
`patch_edge` or `PATCH /api/v1/edges/:id` with `valid_to` or by `DELETE
/api/v1/edges/:id` (refused without it); and `update_with_evidence` for labels
(refused without it) and `truth_value` (left unwritten without it). A delegated run token (`EPIGRAPH_RUN_TOKENS=on`) holds at most
`epigraph_auth::DELEGATED_SCOPE_CEILING`, which has `edges:write` but not
`evidence:write`, so under the remap it reaches the five edge tools and not
the four evidence tools (`submit_ds_evidence`, `update_with_evidence`,
`retract_bba`, `unretract_bba`). Before deploying to a server that issues run
tokens, make sure no delegated run needs those four.

The HTTP twins of three of them ask for `evidence:write` as well, in place of
`claims:write`: `POST /api/v1/frames/:id/evidence` and `POST
/api/v1/mass-functions/:id/retract` and `.../unretract`. Before deploying an
API with that change, run steps 1 to 7 above again if step 7's check does not
report `0 client(s)`. A token minted with a fixed `scope` list needs
`evidence:write` added for these routes (`dekg evidence submit` calls the
first), and a delegated run token does not reach them.

Before deploying a server that asks for `claims:write` to close a workflow's
edge, list the clients that hold `edges:write` without it; the check above does
not, it starts from `claims:write`:

```sql
SELECT id, client_type, status FROM oauth_clients
 WHERE status = 'active'
   AND 'edges:write' = ANY (granted_scopes)
   AND NOT 'claims:write' = ANY (granted_scopes);
```

No row: no client is cut off by its grant. For each row, decide whether the
client closes edges of workflows, and grant it `claims:write` first if it does. A
refresh chain or a fixed `scope` list can be narrower than its client's grant,
so ask the owners of such tokens as well.

The undo is `reprovision-write-scopes --reverse --manifest <file> --reason
<text> --apply`. It restores each client's exact prior arrays and its chains
(by family), and leaves alone (HELD, exit 3) any client whose arrays changed
since. Undo the remap first.

**Access-token revocation (migration 141).** `POST /oauth/revoke` with an
access token records its `jti` in a durable denylist, which the API and the
MCP bearer middleware read. A binary built with it on a database without 141
fails CLOSED: every authenticated request is refused while the lookup errors.
So apply 141 with or before the binaries that read it.

### Refresh scope (migration 140) — a refresh never widens a chain

`epigraph_refresh_token_rotate` (migration 140) and
`oauth/token.rs::handle_refresh_token` issue the PRESENTED refresh token's own
scopes, narrowed to the client's current `granted_scopes` (RFC 6749 section
6), never the client's whole grant. A new chain stores its CONSENTED scopes
(`oauth::scopes::chain_scopes`), not the mint chokepoint's output.

1. **Deploy order (when upgrading across 140).** Migrations apply in number
   order, so 140 goes out after every lower-numbered migration, never ahead
   of them. Migrate 140 BEFORE, or together with, the API binary built for
   it. Either half alone still widens. A binary built for 140, on 118's definer,
   issues a narrow access token but stores a whole-grant successor, which the
   next refresh then issues. A binary built before 140, on 140, stores a
   narrow successor but issues whole-grant access tokens.
2. **A grant does not reach an existing chain.** A scope added to a client
   after its refresh chain was minted is never picked up by refreshing. That
   covers `epigraph-operator grant-client-scope` and the `bootstrap_clients`
   canonical-scope reconcile. A human connector must be re-authorized (a new
   authorization-code grant), and a refresh-only service consumer must run a
   fresh `client_credentials` grant. A revocation still takes effect at the
   next refresh.
3. **A refresh `scope` that names nothing issuable is refused.** A refresh
   request whose `scope` names none of the chain's issuable scopes gets
   `400` with the RFC 6749 section 5.2 body `{"error":"invalid_scope"}`, and
   the presented refresh token is NOT spent. That includes a `scope` whose
   every name the mint chokepoint strips (an admin-only scope while migration
   128's switch is armed, or when the switch cannot be read). A `scope` that
   names some issuable scopes narrows the access token to them (unknown names
   are dropped, as for `client_credentials`), and the chain keeps its scopes.
4. **If you upgrade a database whose chains were rotated under migration
   118's definer:** migration 140 changes only future rotations. A chain
   rotated under 118 already stores the client's whole grant. Every rotation
   re-caps its expiry at now() plus the client type's TTL (human 30 days,
   service 90 days, agent 24 hours), with no family-age cap, so a connector
   that refreshes at least once per TTL keeps the widened scopes
   indefinitely. Decide, per chain.

   **What a revoke stops, and what it does not.** Revoking a chain (either
   function below) stops its NEXT refresh, and ends any elevation session on
   that family at once (migration 125's `refresh_tokens_end_elevations`
   trigger). Access tokens the chain already issued stay valid until they
   expire: at most 1 hour for a `human` or `service` client, and 15 minutes
   for an `agent` one. The bearer check consults only the per-`jti`
   access-token denylist (migration 141), never the refresh family. To cut a
   known access token off sooner, revoke it by value at `POST /oauth/revoke`.

   Every query below is read-only and runs on the maintenance DSN. A
   family's root is its first token: its row has `family_id` NULL and its
   `id` is the family id, and every successor a rotation inserts carries
   `family_id` = that id. A live row with `family_id` NULL has never been
   rotated, so 118 cannot have widened it.
   * **Rootless chains: start with these.** A chain whose root row is gone
     (most chains rotated under 118 are in this shape) does not record what
     its consent granted. The only census is a HEURISTIC against the
     client's grant as it stands now:
     ```sql
     SELECT t.id AS live_token_id, c.id AS client, c.client_id, c.client_type,
            t.scopes, c.granted_scopes,
            t.scopes @> c.granted_scopes AS holds_whole_grant
       FROM refresh_tokens t JOIN oauth_clients c ON c.id = t.client_id
      WHERE t.revoked_at IS NULL AND t.expires_at > now()
        AND t.family_id IS NOT NULL
        AND NOT EXISTS (SELECT 1 FROM refresh_tokens r WHERE r.id = t.family_id)
      ORDER BY c.client_type, c.client_id;
     ```
     `holds_whole_grant` errs both ways. It is true for a chain whose last
     118 rotation stored the grant as it stands now, but equally for a
     consent that genuinely asked for everything, and for a client whose
     grant is empty (every array contains `{}`). It is false for a chain that
     WAS widened under 118 when the client's grant has grown since (a scope
     added after that rotation). The stored rows cannot tell these apart, so
     the decision is the operator's.
   * **Chains that still have their root.** The root's scopes are what the
     consent granted, so a live successor holding a scope its root does not
     was widened:
     ```sql
     SELECT t.id AS live_token_id, c.id AS client, c.client_id, c.client_type,
            r.scopes AS consented, t.scopes AS live
       FROM refresh_tokens t
       JOIN refresh_tokens r ON r.id = t.family_id
       JOIN oauth_clients c ON c.id = t.client_id
      WHERE t.revoked_at IS NULL AND t.expires_at > now()
        AND NOT (t.scopes <@ r.scopes)
      ORDER BY c.client_type, c.client_id;
     ```
   * **Revoke one chain** (both cases). A family has exactly one live row, so
     revoking that row ends the chain, and only that one connector must be
     re-authorized (a human re-authorizes it; a service runs a new
     `client_credentials` grant):
     `SELECT public.epigraph_refresh_token_revoke('<live_token_id>', 'revoked');`
     It returns true when it revoked the row, and false when the row was
     already revoked.
   * **Revoke a whole client** (the coarse option):
     `SELECT public.epigraph_refresh_token_revoke_client('<oauth_clients.id>');`
     returns the number of tokens revoked. Mind the blast radius: a human's
     connectors all refresh on that human's ONE per-user client, so this logs
     the human out of EVERY connector, and the same trigger ends every
     elevation session on those families.
   * **Accept** the widening for chains whose consumer is trusted with the
     whole grant, and record that decision.

   Rollback: re-run 118's `CREATE OR REPLACE FUNCTION
   public.epigraph_refresh_token_rotate` block verbatim (owner and ACL
   survive it), and roll the API binary back with it (step 1). Migration 172
   re-states the same definer with pinned built-ins; its undo re-runs 140's
   block.

### Refresh-grant hardening (migration 174) — confidential clients authenticate on refresh; a chain is bound to its connector app

1. **An agent or service refresh carries the client's credential.** RFC 6749
   section 6: a confidential client authenticates on the `refresh_token`
   grant. An agent sends a fresh `client_assertion` (with
   `client_assertion_type=urn:epigraph:ed25519`), and a service sends its
   `client_secret`. Each is checked exactly as the `client_credentials` grant
   checks it (one shared check). A `client_id` on the request must be the
   chain's own. A refresh that does not authenticate is refused (`400
   invalid_client` for a missing or wrong credential, see "Token-endpoint
   error bodies" below; `401` for a foreign `client_id`) and changes nothing: the presented token is neither burned nor rotated, so the
   client can retry with its credential. A later secret rotation or key change
   therefore cuts a live chain. No in-tree consumer refreshes an agent or
   service chain (the agents re-run `client_credentials`). An out-of-tree
   consumer that does must send its credential, or switch to re-running
   `client_credentials`. Human (connector) chains are unaffected. Rollback:
   the previous API binary.
2. **Migration 174 BEFORE the API binary.** 174 adds
   `refresh_tokens.issued_to_client_id` (the connector app that obtained an
   authorization-code chain; no foreign key), a `BEFORE INSERT` trigger that
   gives every rotated successor its family's app, and the operator revoke
   below. It does not restate `epigraph_refresh_token_rotate`, so it commutes
   with any migration that does (172 and 174 may apply in either order). The
   binary built for it reads the column on every refresh and writes it on
   every refresh-token mint. On a database without 174, every grant that
   mints or refreshes a refresh token fails with `500`: the code exchange,
   `client_credentials` (every agent and service token), the
   external-provider grants (every login) and the refresh grant. The same
   holds after 174's UNDO if the binary was not rolled back first. The
   previous binary runs unchanged on a migrated database.
3. **Suspending a connector app cuts that app's sessions only.** A code
   exchange binds the new chain to the app that obtained the code, and refuses
   (`403`) when that app is no longer active. A refresh of a bound chain whose
   app is suspended, revoked or gone is refused (`403`) and burns the
   presented token. The same person's chains through other apps keep
   refreshing. Chains minted before 174 store no app, and are not bound until
   their person re-connects; nothing is backfilled.
4. **Operator revoke keyed by (person, app)**, on the maintenance DSN:
   `SELECT public.epigraph_refresh_token_revoke_client_app('<per-user oauth_clients.id>', '<app oauth_clients.id>');`
   revokes that person's live chains issued to that app and returns how many
   (reason `client`). Migration 125's trigger ends the elevation sessions of
   those families, as for any revoke. It is `SECURITY INVOKER`, and EXECUTE
   is the maintenance role's alone. The coarse per-person lever,
   `epigraph_refresh_token_revoke_client`, still logs the person out of every
   connector. Chains minted before 174 carry no app, so only the coarse lever
   reaches them.
5. **Rollback:** roll the API binary back first, then 174's UNDO (its
   header): drop the trigger and its function, drop
   `epigraph_refresh_token_revoke_client_app`, drop the partial index, and
   drop the column. The rotate definer is untouched by 174, so nothing is
   re-run for it.

### Agent `client_assertion`: version 2 is signed for this server's issuer

An agent authenticates on `client_credentials` (and on the refresh grant of
its chain) with `client_assertion_type=urn:epigraph:ed25519` and a
`client_assertion` that is standard base64 of exactly 88 bytes:

```text
client_assertion = timestamp(8 bytes, u64 big-endian, Unix seconds)
                || nonce(16 random bytes)
                || Ed25519 signature(64 bytes)
```

The wire format is the same in both versions. What the signature covers is
not:

- **Version 2 (use this).** The signature covers

  ```text
  b"epigraph-sig-v1:oauth-assertion:" || issuer || b":" || timestamp(8, big-endian) || nonce(16)
  ```

  where `issuer` is the `issuer` member of this server's
  `GET /.well-known/oauth-authorization-server` document, byte for byte (UTF-8,
  no trailing slash; it is `EPIGRAPH_PUBLIC_BASE_URL` without one). Read it
  from that document: it is **not** the URL the client connects to (not the
  `/mcp` resource, not the token endpoint, not a load-balancer or internal
  address), and a client that signs for anything else is refused. The
  timestamp and nonce in the signed message are the same bytes as the first
  24 bytes of the assertion. Built by
  `epigraph_crypto::oauth_assertion_message`.

  Worked example (pinned by the golden-bytes test in
  `crates/epigraph-crypto/src/domain.rs`): issuer `https://epigraph.example`,
  timestamp `1700000000` (`0x6553F100`), nonce `00 01 02 … 0f`. The signed
  message is these 81 bytes, in hex:

  ```text
  65706967726170682d7369672d76313a6f617574682d617373657274696f6e3a   "epigraph-sig-v1:oauth-assertion:"
  68747470733a2f2f65706967726170682e6578616d706c653a                 "https://epigraph.example:"
  000000006553f100                                                   timestamp, big-endian
  000102030405060708090a0b0c0d0e0f                                   nonce
  ```

  and the assertion sent is `000000006553f100 || 000102…0f || signature`.
- **Version 1 (deprecated).** The signature covers the bare 24 bytes
  `timestamp || nonce`. It names no server, so an assertion is good at every
  server that knows the agent's key. Still accepted by default; see below.

For both versions the timestamp must be at most 300 seconds old and at most
30 seconds in the future, and the nonce is single use per key (migration
213): a replayed assertion is `400 invalid_client`. The server tries
version 2 first, then version 1.

**`EPIGRAPH_ASSERTION_V1`** (`accept` by default, or `refuse`; any other
value refuses the boot) decides whether a version-1 assertion still
authenticates.

- Under `accept`, each accepted version-1 assertion logs a warning naming
  the client and writes one `security_events` row
  (`event_type = 'oauth_agent_assertion_v1_accepted'`, client in `details`),
  only after its nonce is spent, so a replay never counts.
- Under `refuse`, it is `400 invalid_client`, like every other failed client
  credential, and nothing is written.

Rollout:

1. Deploy the API. Nothing changes for clients: version 1 is still
   accepted.
2. Move every agent client to version 2. Find the clients that still sign
   version 1:

   ```sql
   SELECT details->>'client_id' AS client_id, count(*), max(created_at) AS last_seen
     FROM security_events
    WHERE event_type = 'oauth_agent_assertion_v1_accepted'
    GROUP BY 1 ORDER BY last_seen DESC;
   ```

   Cross-check the API log for `Agent assertion accepted as VERSION 1`
   (a warning naming the client): the row is written fail-open, so a log
   line with no matching row means the count is not being recorded and must
   be fixed before step 3.
3. Once no client has appeared there for longer than its token cadence (an
   agent access token lives 15 minutes), set `EPIGRAPH_ASSERTION_V1=refuse`
   and restart the API. Rollback: unset it (or `accept`) and restart.

### Token-endpoint and revocation error bodies (RFC 6749 section 5.2, RFC 7009)

A contract change for clients of `POST /oauth/token` and `POST /oauth/revoke`
(backlog 31d799b3 and cd96cd49):

1. **A confidential client that fails to authenticate gets `invalid_client`.**
   On the `client_credentials` grant and on the refresh grant of an agent or
   service chain, every client-authentication failure (an unknown or missing
   `client_id`, a missing, malformed or wrong `client_secret` or
   `client_assertion`, a replayed assertion) answers
   `{"error":"invalid_client","error_description":"client authentication failed"}`.
   The description is the same for every case; the reason is in the API log
   (`confidential client authentication failed`, with `reason=`).
   * The status is `400`: the client authenticated in the request body
     (`client_secret_post`, the only method the server metadata advertises),
     so RFC 6749 section 5.2 owes no challenge.
   * A request that carried `Authorization: Basic ...` (not accepted) gets
     `401` with `WWW-Authenticate: Basic realm="oauth", charset="UTF-8"`, as
     section 5.2 requires for a client that tried the header.
   * **Before:** `{"error":"Unauthorized",...}` (`401`) for an unknown client
     or a wrong credential and `{"error":"BadRequest",...}` (`400`) for a
     missing or malformed one. A caller that matched the old body text
     (`Unknown client_id`, `Invalid client_secret`) or keyed on `401` for a
     wrong secret must key on `error == "invalid_client"` instead. The
     in-tree and host callers measured treat every non-2xx mint alike.
   * Unchanged: a refresh token that is unknown, spent or presented under a
     foreign `client_id` (`401`), a suspended client (`403`), a human client
     on `client_credentials` (`400`), and a database failure (`500`).
2. **A malformed revocation request gets `invalid_request`.** `POST
   /oauth/revoke` with no `token`, or a body that does not parse, answers
   `400 {"error":"invalid_request","error_description":...}` (RFC 7009
   section 2.2.1) instead of `{"error":"BadRequest",...}`. The status is
   unchanged.

Rollback: the previous API binary. No migration.

## 9. Operator binding, the custodian role, identities, groups and the operator CLI

### Operator binding (migration 122) — deploy order

Every claim must be authored, and written, by an agent bound to a human
operator: a human operator itself, or the holder of a live `operator_links`
row. Anything else is refused with `OPL01`. A write that crosses from one
human into another's group or name is refused with `OPL02`. The invariant,
the error codes and the valve are described in `docs/tenancy.md`
("Operator binding"). This section is the ORDER, because arming is one-way
and every step before it must leave no live writer unbound.

**On a fresh database** (section 2), steps 4–7 find no legacy rows. Do steps
1–3 and 8–9: register the humans, link the writers, register the
workflow-ingest system agent, arm, and smoke-test.

1. **Build** every binary from one commit (api, mcp, `epigraph-migrate`,
   `epigraph-operator`, `epigraph-tenancy-backfill`).
2. **Migrate 122** (`epigraph-migrate`, on the migration DSN). It enforces
   nothing: it adds the trigger, the arming table (empty) and the definers.
   Binaries built before it keep working. Binaries built with it need it on
   their default-declaration path (it fails closed with `42883` without it),
   so migrate BEFORE they serve.

   2b. **Register the human operator(s)** (maintenance DSN, audited):
   `epigraph-operator register-human-operator --agent <the human's own agent>
   --client <that human's own OAuth client id> --reason <text> --apply`.
   Then read back `human_operators.client_id` and confirm it is the client
   you named.
   - `--client` is required, never inferred. The application role may insert
     `oauth_clients` rows, so take the client id from an out-of-band record
     of the person's own client, not from a listing of active `human`
     clients.
   - Only the agent of an active human OAuth client can be registered. From
     122 on, no link can be recorded to anyone else, so this step precedes
     every link below.
   - Check that no dynamically registered `human` client's agent is in the
     registry.
   - The registration records that one client. Suspending it later is what
     un-registers the human in effect. `revoke-human-operator --agent <id>
     --reason <text> --apply` revokes the registration outright. That is final
     for the row: every agent live-linked to the human stops authoring
     (`OPL01`).
3. **Live-link the live writers** that are not human operators:
   `epigraph-operator link --agent <id> --operator <human> --apply`, on the
   maintenance DSN. `link` also takes `--agent-model` with
   `--agent-system-prompt-hash`, or `--identity-pubkey`, to name an agent by
   the identity a stdio `epigraph-mcp` derives.
   - `link` refuses an OAuth principal. See "HTTP principals" in
     `docs/tenancy.md`, and resolve those before step 8. An HTTP service or
     agent client can instead be allowed to write as a bound agent without
     a link: `allow-author-binding-client --client <id> --operator <human>
     --reason <text> --apply` (migration 149). It exits 3 when the allowance
     is recorded but does not bind (`ALLOWED-BUT-INEFFECTIVE`);
     `revoke-author-binding-client` ends it.
   - Read `link`'s `FOREIGN-WRITE` lines (writer rows in groups the operator
     does not write) and decide each; `--revoke-foreign-writes` revokes them
     and writes one `operator.foreign_writes_revoked` row to `security_events`.
     A row that is its group's LAST admin is kept and says so. What can be done
     about it depends on the group:
     - a team made by the team-group verbs: `group-member add --role admin` or
       `group-member set-role --role admin` for a registered human, then re-run;
     - another team, or a community: no command changes a member's role there.
       An admin of the group can add somebody new as an admin with
       `POST /api/v1/groups/:id/members`, then re-run. The kept agent is that
       group's last admin, so this needs a token of its own; an agent without an
       OAuth client has none, and its row stays;
     - a personal group: no command gives it another admin, so the row stays.
   - Linking a SHARED system identity (the workflow-ingest agent) to one
     human makes that human own every workflow row, and the request paths
     then refuse other humans' callers.
   - Resolve each identity to link by a value the code sets (its public key,
     or the id a service is configured with), never by a display name: an
     identity minted lazily by a shared code path can carry a generic name.
   - Include every service that writes claims on a PRIVILEGED DSN as a
     configured service agent (a downstream product mounted through the MCP
     federation, for example). Such a session is checked on its author alone,
     so that agent must be bound.
   - Do all of this here, before step 4. A writer that step 4 finds quiet is
     tied RETIRED, and a retired link is permanent: it is never promoted to a
     live one.
   - To end one live link later, `retire-link --agent <id> --reason <text>
     [--revoke-membership] --apply` (migration 191): the agent stops acting
     for its operator, which keeps ownership of its claims. It is refused
     while the agent still holds a live writer/admin row in the operator's
     group, unless `--revoke-membership`.
4. **Tie the legacy authors** (an upgraded database only). Register EVERY
   human first (step 2b). The other-human lineage skip consults the registry,
   so an agent operated by a not-yet-registered person would be tied to
   `--operator` for good; the read-only query is in `docs/tenancy.md`,
   "Existing rows". Then run `epigraph-operator link-legacy-authors --operator
   <human>` (a dry run: read the SKIPPED lines), then `--apply`. Give every
   `recent_writer` it skips a live link (step 3) or an explicit decision.
   `link-retired --agents-file <f> --operator <human> --apply` records
   retired links for an explicit list.
5. **Backfill** as the maintenance login (an upgraded database only), ONLY
   after the operator has decided who owns the legacy corpus
   (`--legacy-owner operator|platform`, required, with no default):
   `ANALYZE claims`, then `epigraph-tenancy-backfill run --legacy-owner
   <decision> --dry-run`, then the same without `--dry-run`.
   - It is batched, resumable and boundable: `--max-runtime` stops between
     batches with exit 3, and `--entity` runs one arm.
   - It rewrites claims and, through 070's arm (d), their derived rows. Check
     free disk first (the write volume lands in WAL), and
     `VACUUM (ANALYZE)` the rewritten tables between windows.
   - Embedded claims dominate the cost, because each update inserts into the
     HNSW indexes. See `docs/tenancy.md` "Running the backfill" for the cost
     model and the drop-and-rebuild alternative.
6. **Re-own** what linked authors' own groups still hold (an upgraded
   database only): `epigraph-operator reown-linked --operator <human>
   --legacy-owner <decision> --manifest-out <path>` (a dry run), then
   `--apply` with a new manifest path. Keep the manifests. `reown-linked` and
   its undo `reown-reverse` need a SUPERUSER DSN, because their probe switches
   the session to the application role. A plain maintenance login is refused
   before anything is written.
7. **Verify**: `epigraph-tenancy-backfill verify --legacy-owner <decision>`
   exits 0. Its REPORT line for linked authors' personal-group rows should
   read zero, or be explained. Rows left there, including those `reown-linked`
   held, cannot be superseded by their author once armed (`OPL02`). They are
   revised on a maintenance DSN (`docs/tenancy.md`, "Existing rows").
8. **Deploy the request binaries** (api, then mcp), and the fleet host
   change: pass the operator id, and run `link` at every spawn, on a
   maintenance DSN.
   - **Register the workflow-ingest system agent BEFORE arming** (migration
     148): `epigraph-operator register-system-agent --role workflow-ingest
     --agent <id> --reason <text>` (a dry run: check that the `AGENT` line
     reads `key=LEGACY`), then `--apply`. Do it BEFORE rotating that agent's
     key, and only once every API and MCP binary (including any container
     image that embeds the stdio MCP server) is at or above 148. The
     registration is immutable. Once armed, an unregistered system agent
     refuses every workflow write, and the census prints
     `SYSTEM-AGENT-UNREGISTERED` while one is missing.
   - Then **arm**: `epigraph-operator arm-operator-binding` (a census; the
     default window is 14 days, `--recent-days`), then `--apply`.
     `--allow-unbound-writers` arms although the census lists unbound recent
     writers, whose writes are then refused.
   - Before `--apply`, confirm that no request unit or stdio MCP
     configuration connects on a privileged DSN. Once armed, such a unit
     refuses to start ("The custodian role", step 4). A unit ALREADY RUNNING
     on a privileged DSN when you arm does not wait for a restart. It
     re-reads its posture every `EPIGRAPH_REQUEST_UNIT_RECHECK_SECS` (30 by
     default, 1 to 300) and exits 1 with `ERROR: stopping: ...` on stderr, so
     an overlooked privileged unit goes down within that interval of
     `--apply`. Restart every request unit after `--apply` anyway, and confirm
     that each boot log carries the `operator binding ENFORCED:` line.
   - The census must list no unbound recent writer you intend to keep. The
     census lists AUTHORS. Writers that do not appear there, and that you
     must inventory separately:
     - a writer that authors as someone else (a service client posting on an
       agent's behalf, a listener acting under a borrowed admin stamp). It is
       bound on its own principal once armed;
     - a claim written on an application connection with NO principal (a CLI
       or job on the application DSN). Once armed it is refused `OPL01`;
     - a tool that registers a FRESH agent per run (or per source) and
       authors as it. Such an author does not exist before the run, so it
       cannot be linked in advance, and once armed its claims are refused.
       Decide each such ingester before arming: author as a bound identity,
       or stop it.
   - Arming binds claim INSERTs. Claim UPDATEs other than a change of author
     stay gated by row security alone. So while a database still carries
     orphan permissive `*_privacy` policies, arming does not isolate claim
     updates between humans (`docs/tenancy.md`, "Scope: claim INSERTs").
9. **Smoke-test**, through the real HTTP route (not a hand-stamped SQL
   session):
   - a claim posted by an unbound principal naming a bound author is refused
     (`OPL01`; HTTP 403);
   - an INSERT on an unstamped application connection is refused (`OPL01`);
   - a claim by a live-linked agent, and one by the human, succeed;
   - the boot logs say "operator binding ENFORCED".

   Count refusals in the logs by the refusal prefix `OPL01:` / `OPL02:` (with
   the colon). The boot lines name the code without it.

**Rollback.** Before step 8's arm, every step is reversible or harmless.
Links are permanent records but grant nothing new, and `reown-reverse` undoes
step 6. After arming, set `EPIGRAPH_OPERATOR_LINK_ENFORCEMENT=off` on the
affected units and restart them. Only binaries built with 122 carry the
valve. The valve relieves `OPL01` only, including the refusal of an unstamped
application session. `OPL02` stays in force, including for an unbound writer
(or another human's agent) that names a bound author or a retired identity
tied to a human. Removing the arming row, or dropping the trigger, is a
superuser DDL act on the migration DSN. To remove migration 122's functions
after step 8, first roll back EVERY binary built against them, not only the
MCP server:

* `epigraph-api`: every claim write through a default declaration calls
  `epigraph_require_bound_author` and `epigraph_require_operator_scope`, and
  every REST workflow write (`/api/v1/workflows/ingest|store|improve`,
  `/steps`, `/steps/delete`) calls the writer-authority checks. Without 122,
  each answers 500 (`42883`).
* `epigraph-mcp`: the HTTP listener reads its signer's binding through a 122
  function at startup and on every tool call, and fails closed without it: it
  refuses to start, and it refuses every call.
* `epigraph-tenancy-backfill`: `verify` inventories 122's definers and
  fails for each one that is absent while `_sqlx_migrations` still records 122.
  A build older than 122 does not list them, so it is the safe one.
* `epigraph-operator`: its binding verbs call 122's definers.

Then drop the trigger and the functions. If migration 123 is applied, undo it
FIRST (next section), because its bodies call 122's. If migration 149 is
applied, run `docs/runbooks/149-undo.sql` before removing 122's functions:
it restores 122's bodies of `epigraph_author_binding` and
`epigraph_human_of`, and every allowlisted client's agent becomes unbound.

No environment variable is required. `EPIGRAPH_OPERATOR_LINK_ENFORCEMENT`
exists only as the emergency valve.

### The custodian role (migration 123) — deploy order and rollback

Instance administration is `role:platform-custodian`, held by a registered
human operator through a timestamped `role_assignments` row. Agents never
hold it. `epigraph_is_instance_admin` keeps its name and answers from the
role. The model and the audit trail are in `docs/tenancy.md` ("The custodian
role").

1. **Preconditions.** Migration 122 applied, and every human who should keep
   instance-admin authority REGISTERED (`register-human-operator`, step 2b
   above) before 123 runs. 123 carries a live `instance_admins` row into an
   assignment only for a registered human, and loudly skips every other live
   row (a NOTICE and a `platform.role_migration_skipped` event). On an ARMED
   database, also measure which application paths rely on an instance-admin
   principal writing across groups or humans: from 123 on, no application
   session is relieved of `OPL02`, so each such write is refused and moves to
   the maintenance DSN (`custodial-supersede`, step 5).
2. **Migrate 123** (`epigraph-migrate`, migration DSN). It adds tables and
   function bodies, one restrictive policy on `security_events`, and small
   triggers on `instance_admins`, `human_operators` and `operator_links`. No
   backfill. `lock_timeout` is 3s; retry on a lock timeout. Binaries built
   before it keep working against it, except `epigraph-instance-admin grant`
   (always) and `revoke` of a principal that holds a live custodian
   assignment, which fail (`CUS05`) by design: end the role with
   `end-role-assignment`. A build with 123 refuses both before connecting and
   names their replacements.
3. **Deploy** `epigraph-api`, `epigraph-mcp`, `epigraph-operator`,
   `epigraph-instance-admin` and `epigraph-tenancy-backfill`, built from the
   same commit.
4. **Check.** `epigraph-operator list-role-assignments` shows the carried
   rows. Bootstrap a custodian if none was carried:
   `epigraph-operator grant-role --role role:platform-custodian --holder <the
   human's own agent> (--valid-to <RFC3339> | --open-ended) --reason <text>
   --apply`. Omit `--granted-by` only while no live custodian exists.
   - Confirm that each request unit acts as `epigraph_app` (its own login,
     with `current_user = 'epigraph_app'`) with `epigraph_bypass() = false`. On an armed database, its boot log must
     carry the line that starts `operator binding ENFORCED:` (with the
     colon).
   - On an armed database, a request unit (`epigraph-api`, and
     `epigraph-mcp` on every transport, a stdio configuration included) on a
     privileged DSN REFUSES TO START. It exits 1 after the ERROR line that
     starts `operator binding NOT ENFORCED for the writer on this privileged
     DSN:`, with `ERROR: refusing to start:` on stderr. Grep the prefix, not
     the word: both lines contain "ENFORCED".
   - Check every unit and every stdio MCP configuration's DSN BEFORE arming.
     Arming turns a privileged request DSN into a unit that no longer
     starts, and a running one into a unit that stops within its re-read
     interval (`ERROR: stopping:` on stderr).
5. **Custodial revisions** of the platform corpus use
   `epigraph-operator custodial-supersede --claim <id> --content-file <f>
   --truth <x> --assignment <the actor's live assignment> --actor <the
   custodian> --reason <text> [--allow-owned] [--apply]` on the maintenance
   DSN.
   - It records a `platform.custodial_act` against the assignment in the same
     transaction.
   - A claim the world group does not own is refused unless `--allow-owned`
     is given, and the act records whether it was.
   - The same transaction records a `supersede` cascade deferral naming the
     custodian. The edge migration and the belief cascade run from it in the
     next `replay_deferred_cascades` run, as for any deferred supersede. The
     replay moves the edges onto the current head of the successor's
     supersedes chain, should the successor have been superseded since.
   - Once the act commits, the successor is embedded on the same session
     (`embedded=true` in the output) when `OPENAI_API_KEY` is set. Without
     it, or when the provider fails, the output says `embedded=false` and the
     successor has no embedding until the next embedding backfill.

`end-role-assignment` ends an assignment. Once migration 130 is applied and
the acting person holds a live passkey, `grant-role`, `end-role-assignment`
and `custodial-supersede` need a confirmed act (`--act <id>`; the exact
conditions are in "Pending admin acts (migration 130)").

**Rollback.** First roll back every binary that calls a 123 function:
`epigraph-operator` (the role verbs and `custodial-supersede`),
`epigraph-api` (privatization records a custodial act and reads the
assignment), and `epigraph-tenancy-backfill` (an older `verify` is the safe
one). If migration 153 is applied, run `docs/runbooks/153-undo.sql` first,
and before it `docs/runbooks/185-undo.sql` if migration 185 is applied (and
before that `389-undo.sql`, `439-undo.sql` and `440-undo.sql`, newest first, when those are). If
migration 130 is applied, run `130-undo.sql` first too (it adds act-taking
overloads of 123's definers).

Then run `docs/runbooks/123-undo.sql` on the migration DSN, in one
transaction:
- it stamps every live `instance_admins` row whose agent holds no live
  custodian assignment, so 083's restored body resurrects no authority ended
  after 123;
- it drops 123's triggers and re-applies 083's and 122's function bodies
  verbatim, so 122's instance-admin principal relief from `OPL02` comes back;
- it drops the `platform.` policy and every 123 definer;
- it lists the holders granted after 123, which exist only in
  `role_assignments`, to be re-granted in `instance_admins` by hand if they
  must survive.

It leaves the role tables, the audit rows and the OCCUPIES edges in place:
that is history, and only a forward fix changes it.

### A lineage stays in its owner group (migration 153) — deploy order and rollback

Once the operator binding is armed, an application session may not leave a
CURRENT claim naming `supersedes` in a different owner group than that
predecessor: at the insert, at a re-open, or when `supersedes` is first set
on a claim that stays current. It is refused `OPL02`, which the
`operator_link_enforcement` valve never relieves. Privileged sessions, the
supersede act (which inherits the predecessor's group), retired rows (the
dedup and consolidate acts) and an unarmed database are unchanged. The rule
and its reason are in `docs/tenancy.md` ("A lineage stays in its owner
group").

1. **Preconditions.** Migration 123 applied. No binary change is needed: the
   refusal is `OPL02`, which every surface already maps.
2. **Migrate 153** (`epigraph-migrate`, migration DSN): one `CREATE OR
   REPLACE` of the claims binding trigger function. It changes no write on
   an unarmed database. It may apply before or after any lower-numbered
   migration that does not re-body that function (sqlx applies every
   embedded, unapplied migration in version order).
3. **Before arming, census the dangling successors** that 153 does not
   revisit (read-only):

   ```sql
   SELECT (p.owner_group_id = '00000000-0000-0000-0000-000000000000') AS world_pred,
          (s.owner_group_id IS DISTINCT FROM p.owner_group_id) AS cross_group,
          count(*)
     FROM claims s JOIN claims p ON p.id = s.supersedes
    WHERE COALESCE(s.is_current, true) AND COALESCE(p.is_current, true)
      AND s.id <> p.id
    GROUP BY 1, 2;
   ```

   (`00000000-0000-0000-0000-000000000000` is the world group's id, a schema
   constant.) What blocks is ANOTHER CURRENT successor of a CURRENT
   predecessor, in any group. 123's inherited-author rule needs "no other
   current successor", and that rule is the only one that admits a supersede
   restating a claim under its unbound or retired-linked author, the
   custodial supersede of a corpus claim included (refused `OPL01`
   otherwise).
   - The `world_pred` rows are custodial edits that would be refused once
     armed. Revise or retire each such successor on the maintenance DSN
     first.
   - The other rows include benign pairs: a same-author first `supersedes`
     within one group needs no inherited rule.
   - A current successor of an already-retired predecessor blocks nothing.
   - The `cross_group` rows are the shape 153 refuses. Migration 153's header
     carries that subset's count alone.
4. **Before arming, confirm the world group has no live writer.** 153
   compares groups only, so a writer of the world group could still attach a
   current successor to a corpus claim in that group, with the same effect.
   The world group has no memberships by design, but nothing enforces it.
   Expect 0 rows:

   ```sql
   SELECT agent_id, role FROM group_memberships
    WHERE group_id = '00000000-0000-0000-0000-000000000000'
      AND revoked_at IS NULL AND role IN ('writer', 'admin');
   ```

   A row is a stop for arming until it is revoked or ruled on.

**Migration 185** builds on 153: once armed, a supersession is bound on its
ACTOR, not on the author its successor inherits. It has no ordering
constraint against the binaries, and it changes no write while the database
is unarmed. Before applying it, check that

```sql
SELECT md5(prosrc) FROM pg_proc
 WHERE oid = to_regprocedure('public.epigraph_claims_require_operator_binding()');
```

prints `292b24b3dfb6b342f6f60d7868666236` (153's body; the value is pinned in
185's precondition). Over any other body, 185 refuses with `55000`, changes
nothing, and stops the migration run.

**Rollback.** `docs/runbooks/153-undo.sql` on the migration DSN, in one
transaction: it restores 123's body of the function and re-asserts its owner.
Run it before `123-undo.sql`. If migration 185 is applied, run
`docs/runbooks/185-undo.sql` first: it restores 153's body of the same
function (and before it `389-undo.sql`, `439-undo.sql` before that and `440-undo.sql` first, when
those are applied: each restores the previous body of the same function).

### Agent identities and the attestor login (migrations 161, 162, 163, 166, 179, 180)

Migration 161 lets a host register an agent identity, declare its
succession ("X succeeds Y in group G, with these prompt files") and record
the prompt files it ran. The database links X to Y's operator only if Y is
live-linked, and a container can never declare a parent.

**The trust boundary is a database role.** Session settings such as
`epigraph.principal_id` can be SET by any login, and agent containers hold an
application DSN, so registration is gated on the connection's ROLE:

* `epigraph_identity_attestor` is created by 161 as `NOLOGIN`, a member of
  nothing. Give it LOGIN and a password out of band:
  `ALTER ROLE epigraph_identity_attestor LOGIN PASSWORD '<secret>';`. Its
  privileges are USAGE on schema `public`, EXECUTE on
  `epigraph_register_agent_identity`, a `SECURITY DEFINER` owned by
  `epigraph_maintenance` whose EXECUTE is revoked from PUBLIC, from
  `epigraph_app` and from its owner, and, from migration 166, EXECUTE on
  `epigraph_role_agent_may_run(uuid)`. No API route registers.
* **Check it** at any time, on the maintenance DSN:
  `SELECT public.epigraph_identity_attestor_faults();`. It must return `{}`.
  It lists any elevated attribute, any membership of the attestor's own, and
  any other non-superuser role that can act as it or make itself able to:
  from migration 350, a member of it in any form (an ADMIN-only grant
  included), a holder of ADMIN OPTION on it, and any non-superuser
  CREATEROLE role. Migrations 161 and 350 raise on any fault if the role
  already exists, and `epigraph-tenancy-backfill verify` reports each one.
* **If migration 161 could not create the role** (no CREATEROLE), it says so
  and skips the attestor grant. Create the role and grant it, as a superuser
  or the owner:

  ```sql
  CREATE ROLE epigraph_identity_attestor NOLOGIN;   -- a member of nothing
  GRANT USAGE ON SCHEMA public TO epigraph_identity_attestor;
  GRANT EXECUTE ON FUNCTION public.epigraph_register_agent_identity(
      bytea, uuid, text, text, text, bytea, jsonb) TO epigraph_identity_attestor;
  REVOKE EXECUTE ON FUNCTION public.epigraph_register_agent_identity(
      bytea, uuid, text, text, text, bytea, jsonb) FROM epigraph_maintenance;
  SELECT public.epigraph_identity_attestor_faults();   -- must be {}
  ```

* **Migration 166's grant, out of band, for the same case.** When the
  attestor is created (or re-created) after migration 166 ran, also run:

  ```sql
  GRANT EXECUTE ON FUNCTION public.epigraph_role_agent_may_run(uuid)
      TO epigraph_identity_attestor;
  ```

  Without it the host's "may this agent run?" question is denied (`42501`).

Migrations 162 and 163 make retiring an agent key close its validity window.
Undo each by re-running 161's `CREATE OR REPLACE FUNCTION
public.epigraph_agent_key_set_status` block verbatim (not 118's, which has no
attested-type gate). Windows closed in between stay closed.

**Separate signing keys.** A host can register an identity key and give the
agent process a different, active `signing` key of that agent:
`--agent-identity-pubkey` / `EPIGRAPH_AGENT_IDENTITY_PUBKEY` with
`EPIGRAPH_AGENT_SIGNING_KEY_FILE` (a 0600 key file, preferred) or
`EPIGRAPH_AGENT_SIGNING_KEY` (environment only, never the command line),
stdio only. `epigraph-mcp-full` refuses to serve unless the signing key is an
ACTIVE `signing` key of the agent the identity key names.

**What an agent's signature certifies** (backlog `a8c6a943`, provisional
ruling `d29f2f75`): a declared configuration, not a computation. Where the
agent signed a claim, the signature binds the claim to the agent's key, and
`authored_by.prompt_snapshot` names the model and prompt hash the agent was
running at the claim's `created_at` (the snapshot the host attestor recorded,
joined at read time; not a signed field of the claim). Neither commits to
which recalled claims fed the output. `recall_events` records retrieval
separately; it is not signed, not linked to the claims the agent then filed,
and pruned after `RECALL_EVENTS_RETENTION_DAYS`. A signed context manifest, a
separate row linked to the claim, is the planned extension once
`recall_events` tenancy is decided.

**Role-attached agents (migration 166).** An agent attached to a role runs
only while a human holds the role. An application write whose acting agent
has a live attachment is refused `ROL01` unless, for every live attachment,
the role has a live human holder and the agent's live-linked human is that
holder. That also refuses an agent still linked to the previous holder after
a handover: grant the role back to its human, or detach the agent and attach
an identity linked to the new holder. An agent that publishes workflow lineages
is replaced by a new one that joins the owner group instead; see "Handing a
curated role over" below. `epigraph-mcp-full` asks the same question
at boot, on every transport, and refuses to start on `may_run = false`.
Attachments are written by a maintenance session
(`epigraph-operator role-attach` / `role-detach`, dry run by default, over
`epigraph_attach_agent_to_role` / `epigraph_detach_agent_from_role`; or a
direct statement that meets the same guards) and by the identity
registration. Order: REGISTER, THEN ATTACH. Since migration 248 the attach
verb refuses (`ROL03`, nothing written) an identity the host has not
registered yet and nothing else binds, because the attachment would make its
first registration abort `AID09` for good; start the identity under the host
once, then attach it. An operator link written before the first registration
still has that effect (the link verb does not check). Also since 248, an
application session is answered `epigraph_role_agent_may_run` only about its
own stamped principal (`42501` about any other agent); the attestor and a
maintenance session are answered about any agent. The stamp is a session
setting, so this stops enumeration only by code that stamps its own
principal honestly, not by a session that forges it. The database
enforces the rule against a writer that does not choose its own principal
(the API, which stamps the authenticated viewer). A container that holds the
application DSN directly can stamp another identity of the same human; the
migration's header states that limit in full.

#### Handing a curated role over

A curator is an agent that publishes a team's workflow lineages. When the role
it works for passes to another human, the new holder brings a NEW curator,
admitted because it is a writer of the group that owns the lineages (backlogs
`f5d657dd`, `cdfc586a`). The old curator is not carried across: an agent is
linked to one operator, ever (`epigraph_link_operator` refuses a second with
`55000`), and an attached agent derives the group, and writes at all, only
while its own human holds the role (`ROL01`).

Nothing about the lineages has to move. A workflow's owner group controls it:
any live writer of that group may `add_step`, `evolve_step` and publish the
next generation. The recorded submitter is provenance: a new generation still
inherits it, and it admits nobody.

Run the steps in this order, on the maintenance DSN. Every command is a dry
run until `--apply`.

The role grant (step 2) and the end (step 5) carry the custodian's flags once
a live custodian exists: without them the database refuses the grant (`CUS03`
without `--granted-by`, `ELV10` without `--act` when that grantor holds a
passkey) and the end (`ELV10` without `--act` while any live custodian holds
one). "`grant-role`: measure, then pick the variant" below and "Pending admin
acts (migration 130)" say which apply. Establish which before step 2, and
that a custodian will be there to confirm the `role.end` act when step 5 is
reached: until it is applied the old side keeps its write access. Do not
confirm that act early, because an act expires after 30 minutes.

1. **Check that the team owns every lineage** the curator publishes. One owned
   by the old holder's personal group admits only that group's writers; move
   it first with `epigraph-operator reown-workflows` (its own section below).
2. **Seat the new holder.** Grant the role, and add the human to the group as
   an explicit writer. The database admits an operated agent to a roster only
   where its human holds an explicit writer or admin row (`GRP03`); holding
   the role is not enough.

   ```bash
   epigraph-operator grant-role --role role:<key> --holder <new holder> \
       (--valid-to <RFC3339> | --open-ended) --reason "<why>" \
       [--granted-by <live custodian>] [--act <id>] [--apply]
   epigraph-operator group-member add --group <group id> --agent <new holder> \
       --role writer --reason "<why>" [--apply]
   ```

3. **Provision the new curator and add it as a writer.** Start the identity
   under its host once, so that it is registered, then link it to the new
   holder. Do not reuse the old curator's key, and do not attach the new
   curator to the role: its roster row is what admits it.

   ```bash
   epigraph-operator link --operator <new holder> --agent <new curator> [--apply]
   epigraph-operator group-member add --group <group id> --agent <new curator> \
       --role writer --reason "<why>" [--apply]
   ```

   Then declare its write scopes in each group it writes, its own personal
   group included (see "Declared write scopes" below). Copy the old curator's
   classes from `agent-scopes list`; do not move its rows, because it must
   keep working until step 5.

   ```bash
   epigraph-operator agent-scopes list --agent <old curator>
   epigraph-operator agent-scopes grant --agent <new curator> --group <group id> \
       --class <class> [--class <class> ...] --reason "<why>" \
       [--apply --manifest-out <file>]
   ```

4. **Verify while the old curator still works.** `epigraph-operator
   group-roster --group <group id>` prints a `DIRECT` writer line for the new
   holder and for the new curator. Then have the new curator make one real
   edit of each lineage, such as its next generation. Stop here if any is
   refused: nothing has been taken away yet.
5. **End the old side.** End the old holder's assignment (`epigraph-operator
   list-role-assignments --role role:<key>` prints its id). That cuts off the
   old holder and every agent that reached the group through the role.

   ```bash
   epigraph-operator end-role-assignment --assignment <old assignment> \
       --reason "<why>" [--act <id>] [--apply]
   ```

   A roster row does NOT end with the assignment. If the old curator or the
   old holder has a `DIRECT` line, which is so for every pair seated by steps
   2 and 3 of an earlier handover, remove the curator's row first and then the
   human's (the human's is refused `GRP03` while its agent is a member):

   ```bash
   epigraph-operator group-member remove --group <group id> --agent <old curator> \
       --reason "<why>" [--apply]
   epigraph-operator group-member remove --group <group id> --agent <old holder> \
       --reason "<why>" [--apply]
   ```

   Neither act ends a declared scope. Revoke the old curator's rows in the
   group (`agent-scopes list` prints their ids):

   ```bash
   epigraph-operator agent-scopes revoke --scope <id> [--scope <id> ...] \
       --reason "<why>" [--apply --manifest-out <file>]
   ```

6. **Check.** `group-roster` lists neither the old holder nor the old curator,
   unless one of them keeps the group for another reason.

Between handovers, a prompt or model change gives the curator's job a NEW
identity, and neither a roster row nor a declared scope passes to it (an
attachment does): repeat step 3 for that identity, remove the old identity's
row and revoke its scopes.

`delete_step` and `deprecate_workflow` need an ADMIN of the owner group, and an
operated agent is never one (`GRP01`), so a human admin of the group makes
those retirements before and after a handover.
`crates/epigraph-api/tests/role_handover_curator.rs` runs steps 2 to 5 on the
application role.

#### Declared write scopes at provisioning and in a handover

`agent_scopes` (migration 356) records which action classes an agent may write
in which group. Once an operator arms the scope doors (migration 370), an
agent without a live row for the group and class is refused `AGS01`. Nothing
declares a scope on its own: a newly registered identity holds none, and
neither do the successors a prompt or model change registers. Each command
below is a dry run until `--apply --manifest-out <file>`, and
`agent-scopes reverse --manifest <file>` undoes an applied run.

**At provisioning.** Register the identity first (start it under its host
once), then declare what it writes. For an agent that writes only its own
material, that is these three classes in its personal group:

```bash
epigraph-operator agent-scopes grant --agent <agent> --group <group id> \
    --class claim_write --class evidence_write --class edge_write \
    --reason "<why, as the agent may read it>" [--apply --manifest-out <file>]
```

For what it writes in a role's group, declare those rows separately and add
`--role-attachment <attachment id>`: they then ride that attachment of the
agent, and the handover below carries them. Never put a personal-group row on
an attachment: the handover would give the next agent a scope in the old
agent's personal group, which is not its own.

**When an attached agent is replaced**, by the new role holder's agent or by a
re-registered successor of the same job:

1. Attach the new agent to the role (`role-attach`). A registered successor
   already has its own attachment, copied from its parent's. The ids of a
   role's attachments, on the maintenance DSN:

   ```sql
   SELECT id, agent_id, valid_from, valid_to, detached_at, inherited_from
     FROM role_agents WHERE role = 'role:<key>' ORDER BY created_at;
   ```

2. Move the scopes riding the old attachment, before detaching it:

   ```bash
   epigraph-operator agent-scopes handover --from-attachment <old attachment> \
       --to-attachment <new attachment> --reason "<why>" \
       [--apply --manifest-out <file>]
   ```

   Each live or not yet open scope is revoked on the old agent and granted to
   the new one with the same group, class and window end; an ended one is only
   revoked. The old agent loses these scopes at once. `NOTICE` marks a scope
   that lasts longer than the new attachment; revoke it when the attachment
   ends. If the new agent already holds
   one of the keys other than live on the new attachment, the command lists it
   as `HELD` and writes nothing: revoke that row, then run it again. Scopes the
   old agent holds off the role stay with it.
3. Declare what the handover did not carry: the new agent's classes in its own
   personal group, as at provisioning, and any off-role scope it still needs
   (`agent-scopes list --agent <old>` shows the old agent's).
4. Detach the old agent (`role-detach`). A detach does not end the scopes
   riding it, so a skipped step 2 leaves them on the old agent; step 2 still
   works after the detach. The reverse of step 2 does not: it takes the
   scopes from the new agent but cannot return them to a detached attachment
   (`HELD`, exit 3), so applying it leaves neither agent with them.

#### Role bindings and legacy parents (migrations 179, 180)

**Group bindings that admit only attached agents (migration 179).**
`define-group-role` and `bind-group-role` take
`--agent-mode holder_only|registered_agents|attached_agents`. 179 checks the
md5 of the three 165 function bodies it re-states, and refuses with `55000`
(nothing changed) over any other body.

**Legacy fleet parents (migration 180).** Registration accepts a legacy
fleet identity as a parent (`AID03`). `epigraph_record_legacy_succession(child,
parent, group_folder, reason)` (maintenance-only, audited) records, after the
fact, a succession that an `AID03` refusal skipped. Take the
(child, parent, folder) triple from the host's refusal alert, and run the
record before the legacy links retire. 180 checks the md5 of 166's
registration body and refuses with `55000` over any other.

**Rollback.** `docs/runbooks/180-undo.sql` before `166-undo.sql`.
`166-undo.sql` restores 165's writer-scope body, 123's attribution body and
161's registration body. Roll back first any `epigraph-mcp` built against
166, because it calls `epigraph_role_agent_may_run` at boot and refuses to
start without it. 161's own undo is a statement list in its header (section
8 of the file). It ends with `DROP ROLE epigraph_identity_attestor`, which is
cluster-wide: run that only once no database uses the role. Linked agents
keep their links.

### Keyless team groups and role-derived membership (migrations 164, 165)

A team group is a visibility boundary, not an encryption one. It is created
and administered only through maintenance verbs:

```
epigraph-operator create-group --kind team --name "<name>" --admin <registered human's agent> --reason <text> [--apply]
epigraph-operator group-member add|remove|set-role ...        # see --help
epigraph-operator define-group-role --key role:<key> --description <text> --group <id> \
    --member-role reader|writer [--agent-mode ...] --reason <text> [--apply]
epigraph-operator bind-group-role --role <key> --group <id> --member-role reader|writer [--agent-mode ...] --reason <text> [--apply]
epigraph-operator end-group-role-binding --binding <id> --reason <text> [--apply]
epigraph-operator group-roster --group <id> [--at <RFC3339>]
epigraph-operator role-attach --role <key> --agent <id> [--valid-from <RFC3339>] [--valid-to <RFC3339>] --reason <text> [--apply]
epigraph-operator role-detach --role <key> --agent <id> --reason <text> [--apply]
```

Without `--apply`, each verb's writes and audit row roll back.
`role-attach` and `role-detach` attach an agent identity to a role
(migration 166) or detach it, for the `attached_agents` mode (179). They
print the rows the act writes or ends (`COPY` for each succession copy an
attach follows onto, `DETACHED` for each row a detach ends) and the
role-derived memberships of every identity the act can change, before vs
after (`MEMBERSHIP GAINED|LOST|KEPT`). When the window the act concerns
opens later than now (an attach `--valid-from` in the future, or a detach
of a row that has not opened yet), both sides are read as of that opening
and an `EVALUATED-AT` line says so. `role-attach` prints `UNREGISTERED` for
an identity the host never registered: register a host identity first (see
"Order: REGISTER, THEN ATTACH" above).
`group-roster` prints a `MEMBER` line per binding-derived member and a
`DIRECT` line per live row of the group's own roster (what `group-member add`
writes, and the admin a team group is created with); the last line counts both
(`members=<derived> ... direct=<rows>`).
`define-group-role` and `bind-group-role` bind a NON-ELEVATING catalog role to
a group. Every registered human holding a live assignment of the role is then
a member, computed and never written, and the membership lapses at the
assignment's end. A role that elevates or reads the audit trail is refused
(`GRB01`). The member verbs refuse the last live admin's removal or demotion.
The rules are in `docs/tenancy.md` ("Keyless team groups", "Group membership
that follows a role"). Each migration's undo is a statement list in its
header. Those undos were exercised on throwaway databases only.

### `epigraph-operator restrict-claims` — the audited admin privatization act (no migration)

This verb moves listed PUBLIC claims into a target group with
`visibility = 'group'`, together with every row that follows them: evidence,
reasoning traces, BBAs, versions, challenges, frame assignments, fragments,
and every edge with the claim as an endpoint, other writers' rows included.
`reown-reverse` reverses it exactly. It runs on the maintenance DSN like the
other operator verbs, and like `reown-claims` it needs a SUPERUSER DSN (its
readability probe switches the session to the application role). Module doc:
`crates/epigraph-cli/src/operator/restrict.rs`.

```bash
# dry run: plan, held claims with reasons, per-table counts, a sample, ENFORCED/UNENFORCED
epigraph-operator restrict-claims --claims-file ids.txt --target-group <group> \
    --operator <person> --manifest-out restrict-1.jsonl
# apply: repeat the dry run's eligible count back
epigraph-operator restrict-claims ... --manifest-out restrict-1.jsonl --apply \
    --confirm-count <N> --ruling "<decision>" --reason "<why>" [--accept-unenforced]
# undo (several manifests: pass them all; applied newest first)
epigraph-operator reown-reverse --manifest restrict-1.jsonl [--apply]
```

- **A crashed run's manifest**: a run that crashed mid-append can leave a torn
  final line, which `reown-reverse` refuses unless `--allow-truncated-tail`
  (on any manifest it reads). Every record of the torn batch
  is phantom, because its batch never committed. First prove from the
  database that that batch rolled back. Then reverse the crashed manifest
  TOGETHER with every manifest a resumed run wrote, in one `reown-reverse`
  call, dry run first and then `--apply`: it applies them newest first, so the
  crashed manifest cannot restore rows a later run moved again.
- **Eligible**: public and world-owned (`--allow-non-world-owner` admits other
  public owners, including the target itself: a public claim the target
  already owns is narrowed in place, owner unchanged). The target must be an existing `active` group, not world or
  seed, administered by `--operator`. A claim whose move would make another
  group's row readable to the target's members (for example an edge declared
  `('group', H)`) is HELD, not widened, and nothing is moved for it;
  the other listed claims still move, and the run exits 3. For an edge the
  `HELD-UNDER-LOCK` line names it and its group: have the link's owner move or
  remove it, then run the command again for that claim. Pinned evidence is left
  as it is.
- **Enforcement**: the run detects legacy permissive read policies (and row
  security disabled) on every table it touches. `--apply` refuses while any
  exist unless `--accept-unenforced`. The report and the audit row then say
  UNENFORCED, because an application session can still read the moved rows.
- **Manifest**: the header comes before the first batch, and each batch's
  prior tuples (owner, visibility, co-owner, `writer_owned`) are fsynced
  before its write. A manifest is never overwritten: a resumed run takes a
  new path, and moved claims count as done. `--max-batches` bounds one run.
- **Audit**: one `security_events` row per applied run
  (`privatization.cli_restrict`) and per reversed manifest
  (`privatization.cli_restrict_reverse`), attributed to `--operator`. It is
  written in the first batch transaction that changes anything. It carries
  the ruling, the reason, the target, the planned counts, the operator login
  and process, the SHA-256 of the id file and of the manifest header (the
  whole manifest on reverse), and ENFORCED/UNENFORCED.
- **Reverse** restores every recorded row and edge to its own recorded tuple,
  never to a meet recomputed from its endpoints (an edge declared group
  between public claims stays group). An edge whose other moved endpoint is
  held keeps its narrow meet until that endpoint is reversed. A clustering run
  between the act and the reversal does not hold a claim: its
  `claim_cluster_membership` and `claim_neighborhood_membership` rows follow
  the claim while they stand on its tuple, the output counts them, and rows
  its retention sweep deleted are not missed. The
  declassification interlock is armed transaction-locally around the one
  claims UPDATE, for claims recorded as originally public only.
- **Nodes stay; links narrow.** The claim's own dependent rows (evidence,
  traces, BBAs, beliefs, versions, challenges, triples, revocations) and its
  LINK rows (edges, cluster / frame / neighbourhood assignments, entity
  mentions, provenance links) narrow. A node at the other end (another claim
  or its evidence, a frame, a cluster, an entity) is never written. (A
  harvester fragment was the one shared node the cascade reached until
  migration 354 dropped the harvester tables.) The classification is
  `restrict::TABLE_ROLES`, and an unclassified table is refused.
- **Edges with an evidence endpoint** (claim→evidence, evidence→evidence)
  are not re-met by the tenancy trigger, so the tool narrows them itself: an
  edge is no more visible than its least visible endpoint. Each takes the
  meet of its endpoints (the same tuple a claim-endpoint edge gets) unless it
  is already at least as narrow. Each is recorded and restored like every
  other edge. The plan counts them (`EVIDENCE-ENDPOINT-EDGES`).
- **Edges of what follows the claim** (its experiments, their results, the
  analyses that conclude on it) are re-met by the tenancy trigger since
  migration 546. The tool predicts, records, counts and restores them like the
  claim's own edges, whichever claims an analysis concludes on besides, and
  also when the other end of the edge belongs to a claim that is held. It
  holds every listed claim that would move the edge (`HELD-UNDER-LOCK`) when
  the edge is private to a group other than the target.
- **Locks**: each batch, dry runs and reversal included, holds `SHARE ROW
  EXCLUSIVE` on `edges` and the derived tables with no key to claims
  (`LOCKED-PER-BATCH`), as `regroup-claims` does. An edge inserted on a
  claim being restricted therefore either lands before the batch reads its
  rows (and is narrowed with them) or is stamped after the move; it can no
  longer commit public on a restricted claim. Every write to those tables on
  the instance waits for the batch; keep `--batch-size` small on a busy
  instance.
- **Belief follows, right after the batch.** A public claim stops counting
  evidence that reached it from a restricted claim, and counts it again after
  the reversal. Once a batch has committed and let go of its locks, the command
  refolds the moved claims, the claims their edges feed and those further down,
  up to 250 per transaction, before it starts the next batch; the output counts
  the first two (`beliefs refolded`; a dry run refolds nothing and counts
  `beliefs to refold`), and a `BELIEFS` line follows each part. Until then a
  reader sees the earlier number, except on a moved claim with new readers: that
  one is refolded in the batch, from what those readers may see. When the
  command dies there, or prints `BELIEFS-LEFT` (another writer held a claim for
  15 seconds, say), the replay (`replay_deferred_cascades`) does it, normally
  within two minutes; nothing has to be run again. `BELIEFS-CHECK` means that all
  is refolded and the replay only looks once more, because clients were writing.
  `RESULT` counts both. A batch that says another session held rows it needs was
  rolled back whole: run the command again. A stored fold written since
  the act goes back with its claim. A community's mass override written since is
  no fold: the reversal holds its claim and names the row and the community,
  whether or not the community had a stored row before the act. A
  compound that counted a restricted claim goes to full ignorance (0.5) until
  it is folded again, and the reversal does not bring its number back. A
  `truth_value` set by hand stays.
- **Not covered (outside the reversal contract)**: `claims.updated_at`. Its
  trigger (migration 001, unconditional `BEFORE UPDATE`) stamps `now()` on the
  apply and again on the reverse, so a reversal does not restore it, and both
  acts look like content updates to a reader that sorts or filters on it. The
  manifest does not record it and `reown-reverse` does not claim to restore
  it. Putting it back would need the trigger disabled around the claims
  UPDATE (an `ACCESS EXCLUSIVE` lock on `claims`) or a migration that makes
  the trigger skip tenancy-only updates; neither is part of this tool. Read
  `updated_at` as "last written", not "last edited", on restricted claims.

### `epigraph-operator regroup-claims` — move group-private claims between groups (no migration)

This verb moves listed claims that are `('group', <source>)` to
`('group', <target>)`, together with every row that follows only them, keeping
`group` visibility. It is for claims an earlier act put in the wrong group:
`restrict-claims` moves only public claims, and reversing the earlier act
first would make the claims public for a while and, on a linked graph, can
leave a shared edge public while its other end stays private. Nothing this
verb does makes a row public. `reown-reverse` reverses it exactly. It needs a
SUPERUSER DSN, like `restrict-claims`. Module doc:
`crates/epigraph-cli/src/operator/regroup.rs`.

```bash
# dry run: plan, every held claim with its reason code, every co-owned edge and
# source-node edge, a sample
epigraph-operator regroup-claims --claims-file ids.txt --source-group <group> \
    --target-group <group> --operator <person> --manifest-out regroup-1.jsonl
# apply: repeat the dry run's eligible count back
epigraph-operator regroup-claims ... --manifest-out regroup-1.jsonl --apply \
    --confirm-count <N> --ruling "<decision>" --reason "<why>"
# undo (several manifests: pass them all; applied newest first)
epigraph-operator reown-reverse --manifest regroup-1.jsonl [--apply]
```

- **Who**: `--operator` must be a registered human operator and a live admin
  of both groups. The target must be an active `team` or `community` group,
  or the operator's OWN personal group (the group carrying
  `did:epigraph:personal:<operator>`, created by the operator). Another
  person's personal group is refused, and so is the personal group of an
  agent the operator operates, even when the operator administers it: that
  group is the agent's, and the ownership model moves an operated agent's
  claims out of it (`reown-linked`), never into it. The source is held to
  the same rule: an active `team` or `community` group, or the operator's own
  personal group. Another person's personal group and an operated agent's
  are refused as `--source-group` even when the operator administers them,
  so their claims never leave them through this verb, into the operator's own
  group or into a team (`reown-workflows`' private move applies the same
  rule). Neither group may be the world or seed group, and they must differ.
- **Eligible**: a claim that is `('group', <source>)` and not sealed. A claim
  already `('group', <target>)` counts as done, so a re-run resumes. A public
  claim (`public-claim`) and another group's claim (`not-in-source`) are held,
  and so is a sealed claim (`sealed`): one with a `claim_encryption` row, or
  with a `claim_version_encryption` row on one of its versions (the version
  row would follow the claim away from the group that keys it). The `HELD`
  line names the table.
- **Held whole, never partly moved**: a claim carrying a public row
  (`public-row`), a row owned by a third group (`third-group`), sealed
  evidence (`sealed-evidence`: an `evidence_encryption` row, whose ciphertext
  is keyed to the group that sealed it), a sealed edge the move would
  re-tuple (`sealed-edge`: an `edge_encryption` row; the line names the edge
  and its key group), pinned evidence (`pinned`), or an edge whose new meet
  would drop a group its current tuple requires (`edge-would-widen`). The
  plan applies these checks too, so its eligible count is the number
  `--confirm-count` repeats. Ciphertext is never re-keyed by a move, and it
  never leaves the group it is keyed to, whether the target is a team or the
  operator's personal group. Each batch repeats the checks under its locks,
  with its claims, their evidence and their edges taken `FOR UPDATE` before
  it reads the seal tables, so a seal that lands after the dry run holds too.
- **Edges** take the EXACT meet of their endpoints: the INSERT rule applied
  to what each endpoint is.
  - An edge whose other end is a claim or evidence that stays in the source
    becomes co-owned by both groups, so only a member of both reads it. Every
    such edge is printed (`CO-OWNED-EDGE`) and counted. Edges with an evidence
    endpoint get the same meet, which the tool writes itself because the
    trigger does not re-meet them.
  - An edge whose other end is a NODE with its own tenancy (the `NODE-TYPES`
    line lists them; at head a workflow, frame, context, perspective,
    community, reasoning trace, experiment, experiment result or analysis) is met with
    the node's own tuple. The
    trigger and `epigraph_node_tenancy` count such a node as public, so left
    alone an `executes` edge from a source-private workflow would go to the
    target alone: source-only members would lose it, and target-only members
    would gain an edge naming a workflow they cannot read. The tool writes the
    exact meet instead (co-owned by the node's group and the target) and
    prints every edge to a group-private node that is not the target's
    (`SOURCE-NODE-EDGE`, with the node, and a `source-node edges` count). An
    edge to a public node, or to one in the target, goes to the target alone.
    An edge to a moving claim's reasoning trace is also read through the
    trace, so the batch that moves the trace re-meets it whichever batch
    moves its other end, and an edge from a claim outside the run to a moving
    trace takes the exact meet as well (co-owned, `CO-OWNED-EDGE`; a public
    one holds the claim, `public-row`). An experiment of a moving hypothesis
    and its result (migration 426) follow it the same way: edges onto them,
    the result-to-experiment edge included, are re-met by the batch that
    moves the hypothesis, and the reversal restores them with it. An analysis
    follows the claims it concludes on (migration 472) in the same way. One
    that concludes on private claims of which a batch moves only some goes to
    its agent's personal group; when it has a link of the source, that holds
    the claims that would move (`edge-would-widen`), so move them together, in
    one batch. Once a claim it concludes
    on has been deleted, the next change of another of its claims puts an
    analysis in its agent's personal group, never in public.
    A later act that re-tenants the claim again (another regroup, a
    restriction, the privatization pipeline's re-meet) puts such an edge back
    on the trigger's meet.
- **Locks**: each batch, dry runs included, holds `SHARE ROW EXCLUSIVE` on
  `edges` and the derived tables with no key to claims
  (`LOCKED-PER-BATCH`), so an edge inserted on a moving claim
  while the batch runs either lands before the batch reads its rows or is
  stamped after the move. Every write to those tables on the instance waits
  for the batch; keep `--batch-size` small on a busy instance. Each `BATCH`
  line prints how long its transaction held the locks (`locks held <ms>
  ms`), and the result prints the longest (`longest lock hold: <ms> ms over
  <n> transaction(s) at --batch-size <N>`): about the stall a concurrent
  edge or fragment writer sees per batch. Each figure runs from the
  transaction's begin, so a wait to acquire the locks behind other writers
  is included. There is no fixed figure per batch size; it depends on the
  claims' rows and the instance's load. Measure it: a dry run takes the same
  locks for the same reads and writes, so run the dry run at the
  `--batch-size` you intend to apply with, at a comparable time of day, and
  lower the batch size until the longest hold is one your writers can wait
  (their `lock_timeout` and request timeouts are the limit). Treat the dry
  run's figure as a LOWER BOUND: an apply also fsyncs the manifest and
  commits while it holds the locks, so leave headroom. The locks
  are not narrowed to the moving claims: every edge and fragment writer
  would have to take the same row or advisory lock, which is a schema
  change.
- **Belief follows**, as for `restrict-claims`: each moved claim counts what its
  new readers may read, and a claim that stays stops counting a moved one. A
  moved claim that shows a number its new readers may not be served is refolded
  in the batch itself; the rest follows right after it. A moved claim also loses its VOI score, which the reversal does
  not bring back.
- **Left as they are**: an outsider's challenge (it is the challenger's; it
  is readable with its claim) and a fragment shared with a claim that stays.
- **Invariants per batch**: the row census, every row's end state, and
  readability measured as an unstamped session (unchanged) and as a session
  reading only the source and only the target (each must match the tenancy
  model before and after). A table without enforced row security is refused.
- **Audit**: one `security_events` row per applied run
  (`privatization.cli_regroup`) and per reversed manifest
  (`privatization.cli_regroup_reverse`).
- **Exit**: `--apply` exits 3 when any listed claim was held or the moved
  count differs from `--confirm-count`.
- **Reverse** is a compare-and-swap per claim. A claim something moved since, a
  row written after the act (other than a clustering run's row on the claim's
  own tuple, which follows the claim), a neighbour that moved since, a claim,
  claim version or evidence row sealed since, a sealed edge the reversal would
  change (the run held every sealed edge it would have re-tupled, so such an
  edge was sealed after it), or an edge whose recorded tuple would be wider
  than the exact meet of its endpoints after the restore (an endpoint the
  neighbour watch does not cover moved: another claim's evidence, a node)
  holds the claim (exit 3). An
  edge stays on the meet of its current endpoints until every endpoint the
  manifest moved is back, then takes its recorded tuple. An edge to a
  group-private node that is not in the source (one in the target or one of
  a third group) was already wider than that node before the act, so its
  reversal holds the claim rather than write the wider tuple back: such a
  claim cannot be reversed by this tool. The dry run and the apply predict
  this for every edge and print each one (`IRREVERSIBLE-EDGE`, naming the
  claim, and an `irreversible edges` count with the number of claims).
  `--refuse-irreversible` holds such claims instead of moving them (HELD
  `irreversible`, naming the edges, as `HELD-UNDER-LOCK` lines): each batch
  is probed first in a rolled-back transaction that records nothing to the
  manifest, the named claims are taken out, and the rest of the batch moves.
  Should the real batch still find an `IRREVERSIBLE-EDGE` (an edge written on
  a moving claim between the probe and the batch's locks), it is rolled back
  as a failed batch (exit 2, nothing further attempted); re-run the dry run.
  Under `--apply` a held claim makes the run exit 3, as any hold does; drop
  the held claims from the ids file for an exit 0. The verdict is per batch,
  so a claim whose edge's other end moves in a later batch may be held
  conservatively; a larger `--batch-size` judges more claims together. The
  tool does not restore such an edge's recorded tuple exactly: that tuple is
  wider than its endpoints, which is what the reversal refuses to write.
- **Authority for its first use** (the 17 legacy workflow claims an earlier
  restriction put in the wrong team group): two operator rulings, both of
  2026-11-11. "Do both along with the 25 mixed lineage move" decides the
  move; "Build a regroup-claims verb" authorizes this tool to carry it out.
  The apply's `--ruling` text cites both. Before applying, read the dry run's
  `SOURCE-NODE-EDGE` lines: each is an edge from a group-private workflow (or
  other node) to one of the claims, and it stays co-owned with that node's
  group. Compare the count with the `executes` edges measured on production
  from source-group workflow rows to the listed claims; any other line is a
  reason to stop. Then read the `irreversible edges` count: every
  `IRREVERSIBLE-EDGE` line names a claim the act could not undo (an edge from
  a target-group or third-group workflow, or another node, to it). A count
  above zero is a reason to stop unless the decision accepts those claims as
  not reversible.

### `epigraph-operator reown-workflows --from-visibility group` — move group-private lineages to another group (no migration)

`reown-workflows` moves public lineages (`('public', <source>)`) into a team,
or narrows them in place. With `--from-visibility group` it instead moves
lineages that are ALREADY group-private, `('group', <source>)`, whole to
`('group', <target>)`: every generation, the plan claims they execute (and
their step lineages), every row those carry, and the plan edges. Nothing
becomes public. It needs a SUPERUSER DSN, like `regroup-claims`. Module doc:
`crates/epigraph-cli/src/operator/reown_workflows.rs` ("A private move").

```bash
# dry run: plan, held lineages, LEFT-CLAIM / SHARED-SPLIT / CO-OWNED-EDGE lines,
# ELIGIBLE-WORKFLOW-ROWS
epigraph-operator reown-workflows --canonical-names-file lineages.txt \
    --from-group <source group> --target-group <target group> --operator <person> \
    --from-visibility group --visibility group --manifest-out private-move-1.jsonl
# apply: repeat ELIGIBLE-WORKFLOW-ROWS back
epigraph-operator reown-workflows ... --manifest-out private-move-1.jsonl --apply \
    --confirm-count <N> --ruling "<decision>" --reason "<why>"
# undo (several manifests: pass them all; applied newest first)
epigraph-operator reown-reverse --manifest private-move-1.jsonl [--apply]
```

- **Who**: the source is `--from-group` or, without it, the operator's
  personal group. The rows are private, so the source is held to the same
  rule as the target: an active `team` or `community` group the operator is a
  live admin of, or the OWN personal group of an operator who is a registered
  human operator. Another person's personal group and an operated agent's are
  refused as `--from-group` even when the operator administers them, and an
  operated agent passed as `--operator` cannot move its own group's rows. The target must be another group that
  passes the same rule (the one `regroup-claims` applies). `--visibility
  group` is required and `--catch-up` is refused.
- **Override for a person's own request**: `--override-personal-source
  <owner>` (with `--from-group <the owner's personal group>`) admits that
  person's OWN personal group as the source, for a move the owner asked for.
  It refuses unless the group is active and the owner's own (the owner a
  registered human operator; an operated agent's group is never admitted),
  the owner is a live member of the target, the target is an active team the
  operator (a registered human operator) administers, and `--ruling` and
  `--reason` are given on the dry run too. The operator need not administer
  the source. Each run prints one `SOURCE-MEMBER` line per live member of the
  source; a `NONE` target role means that member loses read of every moved
  row, so seat those members in the target first or accept it. The manifest
  header and the audit row record `override_personal_source`; `reown-reverse`
  reverses it like any private move.
- **Public input is refused**: a public generation holds its lineage
  (`PublicInput`). An unshared public plan claim, or a public row a moving
  claim carries, holds its lineage as a hand-off, and an `--apply` then exits
  3: moving the rest would split the plan. Narrow such a plan in place first
  (the public act, `--visibility group` with the target equal to the source).
- **Left where it is, reported**: a plan claim shared with a lineage the list
  omits (`LEFT-CLAIM ... SHARED`, and `SHARED-SPLIT` when that lineage is the
  source's private one: list both in one run), or owned by another group.
  An edge from a moved row to one that stays in its group becomes co-owned by
  both groups, readable only by a member of both (`CO-OWNED-EDGE`).
- **Held whole**: a private row a third group owns, an edge whose new tuple
  would drop a group its current one requires, an edge to a group-private
  frame, context, perspective, community or reasoning trace that does not move
  (the edges trigger counts a reasoning trace as public, so the edge would go
  to the target naming a node the target cannot read; since migration 258 it
  meets a frame, context, perspective or community with its own row, and the
  hold is kept for those as the conservative choice), and a SEALED row: a plan claim
  with a `claim_encryption` row or a sealed version
  (`claim_version_encryption`), evidence of one with an `evidence_encryption`
  row, or a moving edge with an `edge_encryption` row. A move does not re-key
  ciphertext, and ciphertext never leaves the group it is keyed to, so the
  `HELD-LINEAGE` line reads `<claim|evidence|edge> <id> is sealed (<table>,
  keyed to group <group>)` and an `--apply` exits 3. Each batch re-plans under
  its locks, so a seal that lands after the dry run holds too.
- **Invariants per batch**: the public act's (every row's end state, the row
  census, the unstamped view, the atlas epoch), plus what a session reading
  ONLY the source and one reading ONLY the target read among the batch's rows,
  before and after, each against the tenancy model.
- **Reverse**: as for the public act (all of a manifest or nothing; refused
  when the plan changed or grew since, which a clustering run and its
  retention sweep do not count as, or when a moved claim, claim version,
  evidence row or edge was sealed since: ciphertext keyed to the target never
  goes back to the source).

#### Moving a pinned (scheduled) pipeline

A client that runs pinned workflows reads each generation's plan through
`GET /api/v1/workflows/:id/plan` with its OWN reader principal's token. The
read is viewer-scoped: it answers 404 when that principal can see none of the
generation's `executes` edges, and `hidden_count` counts every plan claim it
cannot read. After the move every row of the plan is owned by the target
group, so that reader principal needs a live membership of the TARGET group;
its membership of the source no longer reads anything of the plan. A client
that also checks each plan item's owner group against the group its pin
records refuses the plan from the moment the move commits until its pins
record the target. A non-member principal the client uses to prove that
outsiders see nothing must NOT be a member of the target.

Operator ruling, 2026-11-12: the pinned procurement pipeline moves, private,
from the team group that runs it to the consultancy team group. In the steps
below `<source>` is the team group that holds the pipeline now and `<target>`
is the consultancy team group. The operator must be a live admin of both, and
both must be active `team` or `community` groups (see **Who** above).

0. Build the lineage list from what the client has pinned, not from memory:
   every pinned root and every child generation a root names. A root that
   names its children only in its own content (no `executes` or `variant_of`
   edge between them) does not join them in the plan, so a child missing
   from the list stays in the source and the root's check refuses it at the
   next fire. If the client binds ONE owner group per schedule owner, every
   pinned lineage of that owner must be in this one act: re-pointing the
   owner's group breaks any of its pins left behind. `--confirm-count` is
   the dry run's `ELIGIBLE-WORKFLOW-ROWS` (generations, not lineages).
1. Before the move, add the reader principal's agent to the target group
   (`epigraph-operator group-member add --group <target> --agent <reader agent>
   --role reader --reason "<why>" --apply`). The plan reader needs read only;
   a writer membership would let it ingest workflows into the group (backlog
   `b15754b0`, ruling `63b0da6e`). Give it this direct `reader` row, not a
   writer row and not a group-role binding. `group-member add` is the
   operator's own audited membership verb on the maintenance session, so it
   writes the `reader` row even where the group's members otherwise join as
   writers; do not grant writer to fit that. An operated agent is still a
   member only where its operator writes (`GRP03`). The verb serves a keyless
   `team` target only, as here, and refuses every other kind (`GRP05`); for a
   `community` target, stop and get the operator's ruling on how the reader
   joins. Check the non-member principal is not in the target
   (`epigraph-operator group-roster --group <target>`). If the client
   publishes new generations, its publishing agent needs a writer membership
   of the target too.
2. Dry run the move (`--from-group <source> --target-group <target>
   --from-visibility group --visibility group`). Stop on any `HELD-LINEAGE`,
   `LEFT-CLAIM` or `SHARED-SPLIT` line for the pipeline's lineages, and on a
   sealed hold in particular (a `HELD-LINEAGE` line reading `... is sealed
   (claim_encryption | claim_version_encryption | evidence_encryption |
   edge_encryption, keyed to group <source>)`): a claim left in the source
   keeps the source as its owner, so an owner-group check refuses the plan,
   and the reader would still need the source; a sealed row's lineage cannot
   move with this tool (it does not re-key ciphertext) and needs its own
   ruling.
3. Pause the client's pinned schedules for these lineages (or pick a window
   with no fire), then apply with the dry run's count.
4. Verify a plan fetch AS the reader principal for each pinned generation:
   200, `hidden_count` 0, every item's `owner_group_id` the target and
   `visibility` `group`. The same fetch as the non-member principal: 404.
5. Change the pins' recorded owner group to the target in the client's
   configuration, have the client verify the pins live, install them, and
   resume the schedules.
6. Undo: `reown-reverse` the manifest, then restore the pins' previous owner
   group.

`reown-claims --claims-file <f> --operator <person> --derived <mode>
--manifest-out <path> [--apply]` moves listed claims into the operator's
personal group. `hide-evidence` hides and pins selected evidence on the
operator's claims; it needs a SUPERUSER DSN for `--apply`, like
`reown-claims`, and `--apply` also requires `--manifest-out <new file>`.
Both are reversed by `reown-reverse`.

### `epigraph-operator reown-seed` — re-home the seed group's rows (no migration)

Before migration 216, migration 074's seed arm stamped every undeclared row a
SUPERUSER session wrote onto `('public', seed)` (`00000000-…-dead`), because
`pg_has_role` treats a superuser as a member of `epigraph_seed`. 216 closed
the arm and left the rows where they were. They are public, so they stay
readable, but the seed group has no members: nobody can act as their owner,
group-scoped views leave them out, and a successor, a new step or a new BBA of
a seed claim inherits the seed owner. `reown-claims`, `regroup-claims` and
`reown-workflows` all refuse a seed owner. This verb has two acts, run in this
order. Both keep visibility, so no reader gains or loses a row. Both select by
`owner_group_id = seed`, not by a list. Module doc:
`crates/epigraph-cli/src/operator/reown_seed.rs`.

```bash
# 1. claims: each to its AUTHOR's own personal group (dry run, then apply)
epigraph-operator reown-seed claims --operator <person> --manifest-out seed-claims-1.jsonl
epigraph-operator reown-seed claims --operator <person> --manifest-out seed-claims-1.jsonl \
    --apply --confirm-count <ELIGIBLE-CLAIMS> --ruling "<decision>" --reason "<why>"
# 2. workflows: every lineage with a seed-owned generation, into a group the operator names
epigraph-operator reown-seed workflows --target-group <group> --operator <person> \
    --manifest-out seed-wf-1.jsonl
epigraph-operator reown-seed workflows ... --apply --confirm-count <ELIGIBLE-WORKFLOW-ROWS> \
    --ruling "<decision>" --reason "<why>"
# undo either act
epigraph-operator reown-reverse --manifest seed-claims-1.jsonl [--apply]
```

- **Who**: `--operator` must be a registered human operator. The seed group has
  no admin who could authorize the act. Both acts need a SUPERUSER DSN, like
  `reown-claims` and `reown-workflows`: they make the same writes on the same
  path, and no new definer is involved. The standing maintenance login stays
  non-superuser.
- **claims**: each seed-owned claim moves to its author's own personal group
  (`did:epigraph:personal:<author>`, created by the author). It is the
  `reown-claims` batch with the author's group as the target. Every row the
  claim carries must be public. Derived rows follow the claim, a writer-owned
  row keeps its writer's group, and edges are not rewritten. A claim whose
  author has no personal group of its own is HELD (`HELD` line). It is never
  given to the world, the operator or anyone else in the author's place.
  `TARGET` lines give each author's group and claim count.
- **claims `--carry-non-public-for <claims-file>`** (backlog 6130955b): an
  audited per-claim opt-in for a seed claim HELD only for NON-PUBLIC EDGES
  (`HELD ... edges=<n>`, for example an edge to a group-private claim). For
  exactly the listed ids those edges move with the claim UNCHANGED: a
  public-to-public owner change does not move a non-public edge's meet, so
  it keeps its owner, visibility and co-owner and the same readers. They are
  not re-owned to the author's group. A `CARRY` line names each listed claim
  and its edge count; a listed id that carries nothing gets a
  `CARRY-NOT-USED` line. Unlisted claims keep the rule and stay HELD, and so
  does a listed claim with a non-public row of any other table (the trigger
  would widen it to public) or a public edge with a non-public endpoint. The
  manifest header and the audit row name the list and the edges carried, and
  `reown-reverse` restores them exactly. Take `--confirm-count` from a dry run
  given the same flag. A batch that ROLLS BACK with "rewrote N edge row(s)"
  holds an edge that is not at its meet: this verb cannot carry that claim,
  and under `--apply` the run stops at that batch.
- **workflows**: this is `reown-workflows --visibility keep` with the seed
  group as the source. The target is required and is never guessed. It must be
  an active `team` or `community` group the operator administers, or the
  operator's own personal group. Only the seed generations move. When the
  target already owns the lineage's other generations, public or private to
  it, the seed generations join them (`REUNITE-LINEAGE` names the target's
  generations and their visibility). The target's own generations are
  recorded in the manifest as seen and are never written, so the reversal
  restores exactly what moved. No row changes visibility, so a seed
  generation stays public beside a private one of the target's, as it was
  before. A lineage with a generation that a THIRD group owns is HELD whole
  (`HELD-LINEAGE`). The act refuses while a plan claim it would move is still
  seed-owned (`SEED-PLAN-CLAIM`), so run `claims` first. A seed plan claim
  that the claims act HELD blocks the workflows act until it is resolved (by
  a ruling on that claim); there is no override. A recorded run
  (`behavioral_executions`) follows its generation (migration 240).
- **What stays**: each act ends with `RESIDUE <table> <n>` lines. For claims
  it counts `claims`. For workflows it counts `workflows` and
  `behavioral_executions`: the runs of a held lineage keep the seed owner.
  `BEHAVIORAL-EXECUTIONS-LEFT-BEHIND` counts seed-owned runs whose workflow is
  not seed-owned. An `--apply` that leaves a seed-owned claim or workflow row
  exits 3. Seed-owned edges and other root tables are not counted, because on
  a large corpus that needs a sequential scan of each table. Count them with
  a read-only `count(*)` per table `WHERE owner_group_id = <seed>` after both
  acts. Neither act moves a seed-owned edge between claims, nor a
  writer-owned derived row whose writer group is the seed group: the claims
  act moves claims and the rows that follow them, and the workflows act moves
  only the seed-owned public plan edges of the lineages it moves. Those rows
  stay seed-owned and show up in that count.
- **Audit**: the claims act writes `operator.seed_claims_reowned`. The
  workflows act writes `operator.workflows_reowned` with `details.command =
  "reown-seed workflows"`. There is one row per applied act.

### `backfill_evidence_type` — legacy BBA typing (no migration, operator-gated)

Every BBA write path stores the canonical `mass_functions.evidence_type`.
Rows written before that are NULL, so `effective_source_strength` uses their
stored `source_strength` (or 0.5) instead of `[evidence_type_weights]`, and
the perspective lens never sees them. This binary types the rows whose stored
provenance determines their type, and leaves every other row NULL, counted
per writer (`combination_method`) and reason. Rules and reasons:
`crates/epigraph-cli/src/evidence_type_backfill.rs`.

- **Authority**: `MAINTENANCE_DATABASE_URL` must be set (the fallback to
  `DATABASE_URL` is refused), and its login must bypass row security.
- **`--calibration <path>` is required**, and must be the `calibration.toml`
  the API and MCP servers load. The report echoes it. A file that does not
  load, or has no `[evidence_type_weights]`, is refused.
- **Dry run by default.** `--apply` writes `evidence_type` only, only on rows
  still untyped, one transaction per `--batch` (default 1000). A re-run
  writes nothing on rows already typed. On a live database it also decides
  the rows written untyped since, by the same rules, so it can type some of
  them (for example a REST input sent without a type on a claim that declares
  one). Run the re-apply right after the apply and expect `written` near 0;
  any rows it does write were created after the first apply started.
  `--max-batches N` bounds a run. Pass the report's `last_id` as `--after` to
  continue.
- **Never typed**:
  - cached combination rows (the predicate the combine-input readers
    exclude);
  - unlabelled agent-less rows that share their (claim, frame) with another
    BBA;
  - `error_derived` / `prior` / `truth_value_seed`;
  - rows whose masses already carry their weight
    (`masses_already_weighted`: agent-less, perspective-less `discount`
    inputs, and lone unlabelled agent-less rows on `research_validity` /
    `paper_validity_*`);
  - other rows labelled with a combination-rule name in any case
    (`combination_labelled_input`);
  - test and backlog rows, and propagated BBAs;
  - linked `observation` / `testimony` / `computation` / `document` tags;
  - declared aliases, and rows with a deciding methodology.
- **Counted, not applied: `openstax_agent_name_only`.** OpenStax extractor
  rows have only their agent's name to go on. Typing them `logical` would
  move them from 0.3 to 0.85, and that needs its own operator decision.
- **Beliefs**: typing changes the weight each typed row contributes (the
  calibrated weight of its type, times the locality factor) and nothing else.
  Cached beliefs are NOT recomputed: run the belief recompute after an apply.

### `epigraph-operator delete-frames`

`delete-frames --ids-file <f> [--companion-claims-file <f>] --reason <text>
[--apply --confirm-delete <N> --actor <custodian>]` removes an explicit list
of test or probe `frames` rows, with the rows that cascade from them. It
refuses any frame that a real claim or another row still depends on. Exit 3
means at least one listed frame was refused, and then nothing is written
under `--apply`. It runs on a NOSUPERUSER maintenance login. From migration
410 on, deleting a frame is a custodial act: `--apply` names `--actor`, a
registered human holding a live `role:platform-custodian` assignment, and
the delete goes through `epigraph_custodial_delete_frames`, which re-checks
the custodian and writes one `platform.frames_deleted` row (before 410 the
tool wrote an `operator.frames_deleted` row itself). The maintenance role no
longer holds DELETE on `frames` after 410, so a bare `DELETE FROM frames` on
the maintenance DSN is refused; install the `delete-frames` built with 410
together with it. A `delete-frames`
built for migration 194 purges retracted BBAs through the audited purge
definer (`epigraph_purge_mass_functions`), so install it AFTER 194 is
applied. It refuses, before connecting, a `--reason` that is blank after
trimming spaces or longer than 2000 characters (counted in characters, as
the purge definer counts them): the definer's own bound, checked up front so
the refusal comes before the dry run rather than at the apply. A blank reason
was accepted before when nothing retracted was purged; it is now refused
whatever the frames hold.

### `epigraph-operator wire-document-factors`: belief factors older ingests left out (no migration)

A document's own claim-to-claim relationships (`supports`, `contradicts`, ...)
move belief through one stored factor per edge. A first ingest stores every
one, and a re-ingest of a document adds those an older ingest missed. This verb
does the same for documents nobody will ingest again: it selects each belief
edge between two claims that one paper asserts and that has no factor, and
stores the factors in the ingest's own order, each signed by the agent that
ingested the document and owned by the target claim's group. It stores no other
rows: an atom that has no row of its own is left to a re-ingest (see
`atom_without_own_row`).

Install it with (or after) the `epigraph-api` and `epigraph-mcp` whose ingest
wires every edge, so that no new document arrives with the gap.

**1. Dry run, in a read-only session.** It needs a maintenance login (a member
of `epigraph_maintenance`; no superuser, no `BYPASSRLS`) in
`EPIGRAPH_OPERATOR_MAINTENANCE_DSN`, and writes nothing to the database:

```bash
PGOPTIONS='-c default_transaction_read_only=on' epigraph-operator wire-document-factors --out <new file>
```

It refuses a session that is not read-only by default. Do not run it, or the
applied run, while a migration runs.

The plan's beliefs are the server's only under the server's settings:

- Set `EPIGRAPH_API` and the server's belief mode variables. The summary's
  `belief modes:` line says whether they are the same; do not approve a plan
  where they are not.
- Use the server's calibration: its `CALIBRATION_PATH` file if it sets one,
  otherwise a binary whose built-in `calibration.toml` is that of the server's
  build. The server does not report its calibration, so the `calibration:` line
  names the source and SHA-256 and says NOT CHECKED. Compare the digest by hand
  with `sha256sum <the server's file>`, or with
  `git show <the server's commit>:calibration.toml | sha256sum`.

It prints the counts and writes the whole plan as JSON to `--out` (mode 0600):
every factor with its signer, the row it stores (masses and strength) and the
target's belief after it, every claim
whose belief moves (before and after, largest change first), and every edge it
leaves, with the reason. It covers the claims of every group, so keep the file
private. The `plan digest:` line is what an approval refers to: a SHA-256 over
the factors in order (each with its two claims, relationship, signer, the row it
stores and the belief it gives), the belief modes and the calibration.
The beliefs are computed by the wire's and the refold's own functions, not
estimated; an edge whose effect cannot be computed without writing is left as
`not_predicted`.

| Left as | Meaning |
|---|---|
| `ended_edge`, `candidate`, `belief_neutral`, `retired_end` | the edge or one of its claims no longer takes part |
| `ingest_agent_unproven` | no single ingesting agent is proven for the edge from the paper's `asserts`, `processed_by` and ingest records, so nobody can sign; an edge added by a second ingest at the same pipeline version is one |
| `ingest_writer_differs` | the edge was written while one agent's ingest was open, or at its exact time, but its recorded writer is someone else |
| `ingest_writer_unrecorded` | the edge was written while one agent's ingest was open, and it records no writer or is older than the last `epigraph_reown_legacy_edges_to_signer` run, which rewrites that record |
| `ingest_writer_shared` | the edge was written while one agent's ingest was open, by that agent or by another that writes under the same group (all agents of one operator do), and no trace has the edge's exact time |
| `ingest_unmarked` | the paper's `asserts` rows do not name the ingest, and no trace has the edge's exact time |
| `source_not_readable`, `target_not_writable` | the ingesting agent (with its operator's teams) lacks that right today; this decides every edge across two groups |
| `atom_without_own_row` | an atom at one of its ends has no row of its own yet. The document does not hold what that row needs, only the extraction does; ingesting the document again as the atom's author stores the row and then its factors |
| `claim_level_unknown` | a claim at one of its ends has no row of its own, and its `level` property is missing or is none an ingest writes (0 to 3), so nothing says whether it is an atom that lacks its row. Atoms that another tool wrote before the ingest found them are such claims. The JSON lists the edges; decide by hand |
| `not_predicted` | the target's evidence is filed on another frame, or it is assigned another hypothesis |
| `behind_held` | its source waits for an edge held for one of the reasons in the previous nine rows |
| `source_without_belief`, `vacuous` | there is nothing to pass on |

For the five `ingest_` reasons the JSON also gives `likely_agent` when every
trace of the paper names one agent. That is a hint for a decision by hand, not
a proof, and the verb never signs by it.

**2. Stop.** Have the plan reviewed and approved: beliefs move. A backup taken
now is the only complete undo (see step 4).

**3. Apply**, on the same login and settings without `PGOPTIONS`, repeating the
approved plan's digest and the digest of the server's calibration:

```bash
epigraph-operator wire-document-factors --apply --confirm-plan <plan digest> --confirm-calibration <the server's calibration SHA-256> --manifest-out <new file> --reason "<why>"
```

It plans again and refuses, writing nothing, unless the plan has the approved
digest. Before each factor it checks the edge, and the agent's rights on both
claims, once more, and it takes a factor back whose row is not the plan's or
that gives its claim another belief than the plan's; such an edge is listed and
left.
Run it under the API server's belief modes; it refuses when it cannot read
them or they differ (`--allow-mode-skew` overrides). Each batch of at most ten
factors is one transaction that locks its target claims in id order, as an
ingest does, so the services can stay up. A batch that loses a deadlock or a
lock wait is undone and repeated. An edge that keeps failing is listed, and the
edges behind it are left too, so no factor is taken from a belief that lacks
one. Exit 0: all stored. 3: something was left, a `--max-batches` stop
included; repeat from step 1. 1: refused, nothing written. 2: stopped on an
error; committed batches stand.

A factor keeps the belief its source had when it was stored. Factors that
already exist are not taken again, so the summary counts those whose source
moves.

**4. Undo.** `epigraph-operator reverse-document-factors --manifest <file>`
(dry run; `--apply --reason "<why>"` to do it) retracts the run's rows, newest
first, each as its signer, and refolds each claim. With `--apply` it needs
`--confirm-calibration` and the server's settings as the run did. The rows of
sealed claims are retracted only with `--reason withheld`: the dry run says how
many there are, and with another reason they are listed and left (exit 3) while
the rest are retracted. Repeat the command with `withheld` for those.

It is not a complete undo:

- A refold gives the belief the remaining rows support. A claim whose belief
  was out of date before the run does not return to that value, and one that had
  none stays filled: a refold never empties a belief. Such claims are counted,
  and the manifest holds their earlier values.
- A claim that the run assigned to a frame stays assigned.
- A factor that something else stored since then, from a belief the run moved,
  keeps that belief.
- The rows stay, retracted, and count as present: neither a later run nor a
  re-ingest fills those edges again.
- A signer that has since lost its right to write the claim cannot retract its
  row. The row is listed and left (exit 3).

If the run died while it wrote the manifest, the last line is incomplete. The
reversal names it, goes on without it, and lists live factors on the run's
edges that no line records (exit 3). Look at those by hand; it does not retract
them. A line that is broken anywhere else is refused. A manifest that lost whole
lines at its end (by damage or editing; a run syncs each line before it commits)
shows no incomplete line, so the reversal gives no such list and exits 0:
compare its counts with the run's `APPLIED:` line.

### The operator CLI at a glance

Every verb runs on `EPIGRAPH_OPERATOR_MAINTENANCE_DSN`. Writes are audited,
and without `--apply` they roll back. `epigraph-operator <verb> --help` gives
the flags.

**Exit codes: 3 means "not all of it".** `restrict-claims`, `reown-claims` and
`reown-linked` exit 3 under `--apply` when they held a claim or left an
eligible one unmoved (a `--max-batches` stop included), and
`wire-document-factors` when it left a planned factor. What they moved is
committed and in the manifest; read the held lines, then run again for the
rest. A script that runs them under `set -e` must expect it.

`reverse-ingest-markers`, `reverse-retirement-types`,
`reverse-evidence-edges`, `reverse-reciprocal-edges`, `reverse-repeated-edges`,
`reverse-merge-papers` and `reverse-scope-authors` exit 3, dry run or not, when they left a recorded row
as it is (it changed since the run, or is in use). `scope-authors --apply` and
`reverse-scope-authors` also exit 3 when they list a late edge: one that joins a
node of the run to a row outside the group. Each line says whether the applied
reversal takes the group off that edge or no run changes it. A repeated reversal exits 3
too: the rows the first one put back no longer match the manifest.

`reown-oauth-clients` and `backfill-snapshot-groups` exit 3, dry run or not,
when they refuse a listed line, and nothing is written then.
`reown-oauth-clients --reverse` exits 3 when it held a client.
`retype-agents` does the same for a listed agent, and its `--reverse` for one
retyped again since.

| Area | Verbs |
|---|---|
| Agent types | `retype-agents` (and its `--reverse`) |
| Humans and links | `register-human-operator`, `revoke-human-operator`, `link`, `retire-link`, `link-retired`, `link-legacy-authors`, `arm-operator-binding`, `register-system-agent`, `allow-author-binding-client`, `revoke-author-binding-client` |
| Ownership | `reown-linked`, `reown-claims`, `hide-evidence`, `restrict-claims`, `reown-reverse`, `set-workflow-submitter` (and its `--reverse`), `reown-workflow-edges` (reversed by `reverse-workflow-edges`), `list-split-plans` (read-only), `scope-authors` (reversed by `reverse-scope-authors`) |
| Roles and custodians | `grant-role`, `end-role-assignment`, `list-role-assignments`, `custodial-supersede`, `role-attach`, `role-detach` |
| Groups | `create-group`, `group-member add\|remove\|set-role`, `define-group-role`, `bind-group-role`, `end-group-role-binding`, `group-roster` |
| Passkeys and elevation | `passkey-enroll`, `list-passkeys`, `revoke-passkey`, `end-elevation`, `list-elevations`, `verify-confirmations` |
| OAuth clients and scopes | `approve-client`, `grant-client-scope`, `revoke-client-scope`, `grant-authority-scope`, `revoke-authority-scope`, `register-team-authority-reader`, `revoke-team-authority-reader`, `suspend-client`, `revoke-client`, `sweep-dcr-clients`, `list-dcr-clients`, `arm-admin-scopes`, `disarm-admin-scopes`, `reown-oauth-clients` (and its `--reverse`) |
| Prompt history | `backfill-snapshot-groups` (no reversal) |
| Data hygiene | `delete-frames`, `retire-repeated-edges` (reversed by `reverse-repeated-edges`), `wire-document-factors` (reversed by `reverse-document-factors`), `retirement-drift` (read-only; exits 3 when a retirement record disagrees with the pointers and edges its act wrote; a record written before 489 that has no edge is listed as `NO-EDGE` and does not set the exit code) |

**`retire-repeated-edges`: deploy first.** Before the first `--apply`, the API,
the MCP server and every ingest binary must run a build that contains this verb.
Such a build reads a retired repeat as history while its copy is in force; an
older one counts the retired row, and a later ingest of that fact records
nothing and reports no error. The dry run is safe at any time.

Run the apply when supersessions are quiet: both lock the same edges. Exit 2
means the run stopped at a failed batch, which the output names; the batches
before it stand. Take a new dry run, apply its list with a new
`--manifest-out`, and keep both manifests, because each reverses its own run.

**`grant-role`: measure, then pick the variant.** The database decides which
flags a grant needs, and a runbook cannot know in advance:

1. `epigraph-operator list-role-assignments --role role:platform-custodian`.
   With no live custodian, the grant is the BOOTSTRAP: omit `--granted-by`.
   Naming a grantor then fails `CUS03`, because the grantor holds no live
   custodian assignment.
2. With a live custodian, `--granted-by <a live custodian's agent>` is
   required. Without it the grant fails `CUS03`.
3. `epigraph-operator list-passkeys --person <the grantor>`. A grantor with a
   live passkey (migration 130) also needs `--act <id>`: a confirmed
   `role.grant` act whose arguments are exactly the grant's flags. Without it
   the grant fails `ELV10` (see "Pending admin acts (migration 130)").

**`approve-client`.** `/oauth/register` returns the `client_id` string, while
the operator verbs take the `oauth_clients.id` row uuid. `approve-client`
accepts either one (`--client-id <string>` or `--client <uuid>`), maps the
string to the row, and prints both. It approves a `pending` client only, with
exactly the `--scope`s given, and audits the approval. Since migration 188,
the REST approval route answers 501 and names this verb. Since migration 348
an `agent` client also needs `--owner <oauth_clients.id>` (the client that
answers for it, which must be another active client); the verb writes it as
the agent's `owner_id`, prints it, and records it before and after in its
audit row. It is required even when the row already holds an owner (a pending
agent `POST /api/v1/agents` created holds its creator; name it again).
`--owner` is refused for any other client type, which keeps the owner it was
created with.

**`backfill-snapshot-groups`: this cannot be undone.** A prompt snapshot with
no recorded group is readable by admins only (migration 388). This verb
records the group of listed past snapshots, and 388 then refuses to change or
clear it, for every role. The list is a tab-separated file of
`agent<TAB>folder<TAB>group` lines; the folder is matched exactly, and a line
covers every group-less snapshot of that agent in that folder.

1. `epigraph-operator backfill-snapshot-groups --list <file> --reason <text>`
   (dry run). Check every `LINE`: `operator_will_read=yes` means the agent's
   human operator writes the group today, and will read the snapshots once they
   are recorded. `kind` is the group's kind. `ALREADY-SET` snapshots are never
   changed. A line with an unknown or inactive group, the world or seed group,
   or no matching snapshot is `REFUSED`, and the run then writes nothing
   (exit 3).
2. Two more lines are `REFUSED` unless a flag accepts them, and the audit row
   records the flag. A flag covers the whole list, so give such lines a list of
   their own.
   - The folder has another group (`--allow-group-mismatch`): one already
     recorded for the same folder name, under this agent or any other, or one
     that another line of the list gives it. An agent identity changes with the
     model or the prompt, so one folder can have snapshots under several
     agents, normally all in one group. Each other group is printed as
     `OTHER-GROUP` with its agent, with the flag or without it. Correct the
     list unless you know the folder changed hands.
   - The agent has no human operator, or that person does not write the group,
     so only admins would read the snapshot (`--allow-unreadable`).
3. Read the `ADMIN-ONLY` lines: the snapshots the list does not cover. 388 has
   no place to record that one is admin-only on purpose, so note the decision
   where the run is recorded.
4. `umask 077`, then the same with
   `--apply --confirm-count <N> --confirm-plan <digest> --manifest-out <new file>`,
   both values from the dry run. The digest covers every snapshot, its group,
   its reader and the folder's other groups. One transaction, one `operator.snapshot_groups_recorded`
   audit row. The manifest is a record, not an undo.

## 10. Elevation (migrations 124–132)

Elevation is time-boxed, passkey-confirmed, read-only access for a custodian
to rows outside their own groups. Every elevated read is recorded in a log
that the people whose rows were read can see. The model is in
`docs/tenancy.md` ("Elevation"). The subsections below give each
migration's deploy order and rollback, then the order across the whole stack.

### Passkeys (migration 124) — deploy order and rollback

A registered human's WebAuthn passkeys (`person_authenticators`) and the
maintenance enrollment tickets that admit them (`passkey_enrollments`). This
is storage only: nothing reads a passkey for authority until the elevation
ceremony is deployed, and nothing serves the enrollment page until the API
that runs the WebAuthn ceremony is deployed with a relying party configured
(`EPIGRAPH_WEBAUTHN_RP_ID` and `EPIGRAPH_WEBAUTHN_ORIGIN`, section 3).

1. **Migrate 124** (`epigraph-migrate`, migration DSN). Two new tables, their
   triggers and policies, and new functions. Nothing existing changes, and
   there is no backfill. Binaries built before it are unaffected.
2. **Deploy** `epigraph-operator` and `epigraph-tenancy-backfill` built from
   the same commit. `verify` then checks the 124 definers' owner and grants.
3. **Enroll**, once the enrollment ceremony is deployed:
   `epigraph-operator passkey-enroll --person <the human's own agent> --reason
   <text> [--label <device>] --apply` on the maintenance DSN prints a ticket,
   live for 15 minutes, and its ceremony path, `/elevate/enroll/<id>`. The
   human opens it under the public base URL, on the device that holds the
   authenticator. `list-passkeys` shows the result. For a lost device:
   `revoke-passkey --id <passkey> --reason <text> --apply` (audited; final).
   For a stolen or otherwise suspect device, add `--compromised` (migration
   200; "Two revoke modes" in that section).

The default attestation policy requires a verified attestation that chains
to a CA in `EPIGRAPH_WEBAUTHN_ATTESTATION_CA_FILE`, from an authenticator
model on the `EPIGRAPH_WEBAUTHN_AAGUIDS` allowlist.
`EPIGRAPH_WEBAUTHN_ALLOW_SOFTWARE_ATTESTATION` accepts software
authenticators. It is for tests and development only, and a request binary
refuses to start with it on a database armed for operator binding.

Two settings widen that policy; see "Android hardware keys and a synced
second passkey (migration 200)" below.

**Rollback.** First roll back every binary that calls a 124 function
(`epigraph-operator`, any `epigraph-api` that serves the enrollment ceremony,
`epigraph-tenancy-backfill`). Then run `docs/runbooks/124-undo.sql` on the
migration DSN, in one transaction. It reports how many passkeys and tickets
it drops, then drops both tables and every 124 function. The
`platform.passkey_*` audit rows stay (history), and so does 124's
`_sqlx_migrations` row. Re-introducing passkeys is a new migration, and every
human then enrolls again.

### Android hardware keys and a synced second passkey (migration 200) — settings, cost, operator steps, rollback

**The rule, on an armed database.**
- A person's first passkey is always hardware-attested.
- A passkey anchors a later unattested passkey only if it is hardware-attested
  AND still trusted under the configuration the API runs at that moment.
- A synced passkey never anchors, directly or through any chain of acts.

**Why.** `webauthn-rs` checks an authenticator model (AAGUID) only for
`packed` and `tpm` attestation. An Android phone's hardware-backed key
attests in the `android-key` format, which names no model, so it verifies
only under a root trusted for every key it attests. The allowlist's roots
admit only their listed models, so an Android key chaining to a configured
Google root is refused there with "The attestation CA that was trusted
limits the aaguids allowed, but this device does not have an aaguid".

**`EPIGRAPH_WEBAUTHN_ANDROID_KEY_CA_FILE`** holds those roots, kept apart
from the allowlist. A registration is checked against the allowlist first,
unchanged. Only when the allowlist refuses it is it checked against the
Android roots alone. A registration that verifies that way is accepted only
when all of these hold:
- the format is `android-key`;
- the credential is device-bound and the user is verified;
- the attestation itself puts the key in hardware. The leaf certificate's
  KeyDescription must give both `attestationSecurityLevel` and
  `keyMintSecurityLevel` as TrustedEnvironment (1) or StrongBox (2). The
  key's `purpose` (SIGN) and `origin` (GENERATED) must be in the
  hardware-enforced list.
  - The library accepts security level 0 (Software), so this check is the
    API's.
  - Google also publishes a software attestation root. Its statements say
    Software, and they are refused.
  - The pinned library refuses StrongBox (level 2) outright, so a
    StrongBox-only key cannot register until the library parses it.
- the device's boot was trusted when the key was made. The KeyDescription's
  `rootOfTrust` must be in the hardware-enforced list with `deviceLocked`
  true and `verifiedBootState` Verified (0). A TEE attests whatever the
  device booted, so a key from a device with an unlocked bootloader, or
  whose boot chain did not verify, is still TEE-level while the software
  that asked for its user verification is not the vendor's. Refused:
  - an unlocked bootloader;
  - SelfSigned (1): a bootloader locked to its owner's own key, as a custom
    ROM such as GrapheneOS installs. There is no setting to admit it;
  - Unverified (2) and Failed (3);
  - no `rootOfTrust`, or one only in the software-enforced list.

  This is checked at enrollment and at every anchor and lineage use, so an
  Android passkey enrolled before this check from such a device stops
  anchoring, and so does every later passkey whose lineage holds it (a
  security key enrolled on an act that phone confirmed, for example). It
  still elevates: assertions re-check only the status list;
- only the leaf carries a KeyDescription. A chain with a second one, which
  would be an attacker's certificate extending a genuine chain, is refused;
- no certificate of the chain, the root included, is on the attestation
  status list (next item).

The passkey is recorded with format `android-key` and the nil AAGUID. A
`packed` certificate chaining to a Google root is refused.

**`EPIGRAPH_WEBAUTHN_ANDROID_KEY_STATUS_FILE`** is REQUIRED with the Android
roots. It is a local copy of Google's attestation status list:
- the URL is <https://android.googleapis.com/attestation/status>;
- the format is `{"entries": {"<serial>": {"status":
  "REVOKED"|"SUSPENDED", ...}}}`. Google's schema says the key is the serial
  in lowercase hex, but the published list keys its 64-bit serials in
  DECIMAL and its 128-bit ones in hex (measured 2026-11-06: 981 of 1,771
  keys were 17-20 decimal digits). The API therefore looks each certificate
  up in both forms.

Google lists the serial numbers of attestation certificates it has revoked or
suspended, for example leaked device keys. The library loads no CRL and no
status list, so the API reads this file itself. It never fetches it, and no
request reaches the network.

The policy:
- **At boot.** The roots without the file, or a file that is unreadable or
  is not a status list, are a boot error (exit 1). The file alone, without
  the roots, is also a boot error. A file that is valid but stale never
  blocks boot; it refuses Android enrollments and anchors only.
- **At every use.** The file is re-read at every Android enrollment, at
  every use of an Android passkey as an anchor, and at every assertion by an
  Android passkey (an elevation, an admin act's confirmation). A refreshed
  file takes effect without a restart.
- **Any listed serial refuses.** A certificate of the chain listed with any
  status (`REVOKED` or `SUSPENDED`) refuses the enrollment or the anchor.
- **Older than 48 hours refuses (fail closed).** The age is the file's
  modification time. A file older than that refuses, until it is refreshed:
  - every Android enrollment, on BOTH ceremonies. The anchored ceremony
    refuses an Android key whose chain, hardware rules and device binding
    pass but whose standing cannot be checked; it does NOT record it `none`.
    The refusal names the list and says to refresh it, and the API logs it
    at WARN (`passkey.anchor`, "its attestation status list cannot be
    checked");
  - every Android anchor;
  - every OTHER anchor whose lineage holds an Android passkey, a security key
    included, even when that Android passkey is revoked (a person whose first
    passkey was a phone, for example). The API logs those as
    `refusal=lineage_not_attested`, and their enrollments fall back to the
    attested ceremony, which refuses a synced passkey at the finish;
  - every assertion by an Android passkey: its elevation and its admin-act
    confirmations answer `503 attestation_status_unavailable`, the ticket or
    act left live, until the list is refreshed. A person whose only passkeys
    are Android keys cannot elevate during the outage.

  A missing or unreadable file, and one dated more than 5 minutes in the
  future, are refused the same way.
- **A revoked certificate stops an enrolled passkey asserting.** At every
  elevation and admin-act confirmation, after the assertion verifies, the
  API re-checks an `android-key` passkey's stored chain against the CURRENT
  list: a listed certificate (the leaf, a batch intermediate, the root)
  answers `403 attestation_not_in_good_standing`, the ticket or act left
  live, is logged at WARN (`elevate.ticket` / `elevate.act`; the log names
  a ticket, session, act or enrollment by a tag, `epigraph_crypto::log_tag`,
  which SQL computes from an id as
  `left(encode(sha256(convert_to(id::text, 'UTF8')), 'hex'), 12)`), and is
  audited as a `platform.passkey_standing_refused` row (migration 285; so is
  every `503 attestation_status_unavailable`, without the reason, which
  stays in the log). Only the standing is re-checked there: certificate
  validity periods and the TEE/StrongBox and boot-state rules are not (an
  expired attestation chain still elevates). A passkey recorded `none` on
  the anchored path stands as its ANCHOR stands (the passkey that admitted
  it, recorded on its row since migration 285): once the anchor's
  certificate is listed it is refused `403` too, while the list is stale
  `503`, and with its anchor revoked it is refused (and 200's cascade has
  revoked it anyway). A live `none` passkey with no recorded anchor (one
  registered while the software policy served) is refused under the
  attested policy: count them after applying 285 and before deploying the
  API binary that reads its column (the older binary ignores the column, so
  nobody is refused in between), or before switching policy
  (`attestation_format = 'none' AND anchor_authenticator_id IS NULL AND
  revoked_at IS NULL`; the column exists only from 285), and enroll an attested passkey through a
  maintenance enrollment (`passkey-enroll`) for any person whose only
  passkey that is. Only the anchor's own certificate is re-checked, not the
  lineage above it. A standing refusal is audited only while its ticket or
  act and its passkey are live; one that ends in between answers 500,
  unaudited (logged). Under the software policy nothing is re-checked.
- **Keep a retired Android root in the PEM while any passkey chains to it.**
  The same re-check verifies the stored chain to a root configured NOW. An
  enrolled `android-key` passkey whose chain reaches no root in
  `EPIGRAPH_WEBAUTHN_ANDROID_KEY_CA_FILE` (for example after Google rotates
  its attestation roots and an old one is dropped from the file) answers
  `403 attestation_not_in_good_standing` at every elevation and admin-act
  confirmation, as if revoked, and stops anchoring. Before removing a root,
  count the enrolled `android-key` passkeys whose stored chain verifies only
  to it, and re-enroll or revoke them first. An `android-key` passkey under
  a policy with no Android roots at all answers
  `503 attestation_status_unavailable` instead (the WARN log says that the
  roots, not the list, are missing).

Fetching and refreshing the file is an operator job outside the API. A job
that fails leaves the old file in place, and nothing in the API refuses until
the file is 48 hours old. Without an alert, the first sign would be a refused
enrollment or elevation. Install BOTH of the following, because each catches what the other
cannot: a failing run alerts at once, and a job that stopped running (a
disabled timer never fails) is caught by its age.

**1. The refresh job.** It exits non-zero and prints one line on any failure:
a failed fetch, a download that fails the API's parse rule (for example one
non-hex key upstream), or a failed replace. Paths are placeholders:

```bash
#!/usr/bin/env bash
# refresh-android-attestation-status: replace the API's copy of Google's
# attestation status list. Exit 0 only when the file was replaced.
set -euo pipefail
STATUS=/path/readable/by/the/api/android-attestation-status.json
URL=https://android.googleapis.com/attestation/status
TMP="$STATUS.tmp"
fail() { echo "ANDROID-STATUS REFRESH FAILED: $*" >&2; rm -f "$TMP"; exit 1; }
curl -fsS --max-time 30 -o "$TMP" "$URL" \
  || fail "the fetch of $URL failed (curl exit $?); the old file is kept"
jq -e '(.entries | type == "object")
       and (.entries | to_entries
            | all((.key | test("^[0-9a-fA-F]+$")) and (.value.status | type == "string")))' \
   "$TMP" >/dev/null \
  || fail "the download does not pass the API's parse rule; the old file is kept"
mv -f "$TMP" "$STATUS" || fail "could not replace $STATUS"
echo "android attestation status list refreshed: $(jq '.entries | length' "$STATUS") entries"
```

Run it from a systemd timer at least daily (every 6 hours leaves room for a
failed run before the 24-hour warning), as a user that can write the file's
directory, with an alert on failure:

```ini
# android-status-refresh.service
[Unit]
Description=Refresh the Android attestation status list
OnFailure=android-status-alert@%n.service

[Service]
Type=oneshot
User=<a user that can write the file's directory>
ExecStart=/usr/local/bin/refresh-android-attestation-status

# android-status-refresh.timer
[Timer]
OnCalendar=*-*-* 00/6:00:00
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
```

`android-status-alert@.service` is your alert: a oneshot whose `ExecStart`
sends the failing unit's name (`%i`) and its last journal lines through a mail
or chat path whose delivery you have verified end to end. An alert nobody
receives is no alert.

**2. The age check.** It exits 1 and prints one line unless the file exists,
is readable, is at most 24 hours old, is not dated in the future, and passes
the API's parse rule:

```bash
#!/usr/bin/env bash
# check-android-attestation-status: exit 1 with one line unless the API's copy
# of the attestation status list is present, fresh (<= 24h) and well-formed.
set -uo pipefail
STATUS=/path/readable/by/the/api/android-attestation-status.json
MAX_AGE_H=24
bad() { echo "ANDROID-STATUS CHECK FAILED: $*"; exit 1; }
[ -r "$STATUS" ] || bad "$STATUS is missing or unreadable; every Android enrollment and anchor is refused"
age_s=$(( $(date +%s) - $(stat -c %Y "$STATUS") ))
[ "$age_s" -ge -300 ] || bad "$STATUS is dated in the future; the API refuses it"
[ "$age_s" -le $(( MAX_AGE_H * 3600 )) ] \
  || bad "$STATUS is $(( age_s / 3600 ))h old (over ${MAX_AGE_H}h; refused at 48h): the refresh job has stopped or is failing"
jq -e '(.entries | type == "object")
       and (.entries | to_entries
            | all((.key | test("^[0-9a-fA-F]+$")) and (.value.status | type == "string")))' \
   "$STATUS" >/dev/null 2>&1 \
  || bad "$STATUS does not pass the API's parse rule; the API exits 1 at its next restart"
echo "android attestation status list OK: $(( age_s / 3600 ))h old, $(jq '.entries | length' "$STATUS") entries"
```

Run it hourly from your monitoring (or from its own timer with the same
`OnFailure=` alert), and alert on a non-zero exit.

**What the API logs.** These thresholds are constants, not settings.
- **At boot**, after `passkey relying party configured`: the line `Android
  attestation status list` with `path=`, `age_hours=` and `entries=` (INFO).
  Past 24 hours the same facts are a WARN ("older than 24h: its refresh job
  has missed a run"). A file that cannot be read is a WARN too. None of these
  blocks boot.
- **At every use** (an Android enrollment, an Android anchor, an Android
  passkey on a lineage) past 24 hours: a WARN (target
  `passkey.android_status`, `age_hours=`). The file is still used.
- **Past 48 hours:** refused, as above.

The `jq` check in both scripts is the API's own parse rule (an `entries`
object, every key hex digits, every entry a string `status`). A download that
fails it never replaces the good file. The API exits 1 at boot on a file that
does not parse, so a bad file left in place would take the whole API down at
the next restart. The `mv` replaces the file atomically, so a partial download
is never read.
Never use `curl -R`, `cp -a` or `rsync -t` for this step. Each keeps an older
modification time, and a file that looks stale refuses every Android anchor
even though its content is new.

**`EPIGRAPH_WEBAUTHN_ALLOW_SYNCED_ANCHORED_PASSKEY`** (default off) lets a
person add a passkey that carries no attestation, such as a password
manager's synced passkey. It is anchored by a passkey they already hold:
- **The first passkey is always attested.** A person's first passkey comes
  from a maintenance enrollment, which has no act, so it always runs the
  attested ceremony. The setting therefore never lets a maintenance-DSN
  holder plant a first key, and it is served on an armed database. The
  software flag stays refused there.
- **A later passkey may be unattested.** It comes from a confirmed
  `passkey.register` act. Its enrollment takes the anchored path when the
  passkey that confirmed the act (the anchor) passes all of these checks:
  - it is the same person's;
  - it is live;
  - it is HARDWARE-ATTESTED UNDER THE CONFIGURATION THE API RUNS NOW. The
    API re-verifies the certificate chain stored with the anchor's
    credential against today's roots, never the columns its registration
    wrote:
    - `packed`/`tpm`: an allowlist root that still admits its model;
    - `android-key`: an Android root, plus the TEE/StrongBox and boot-state
      rules and the status list above.

    The row's recorded format, AAGUID and backup-eligible flag must also
    agree with that credential. The anchor's certificate validity periods are
    checked NOW, as at registration, so an anchor whose chain has expired
    anchors nothing.
  - every passkey on its LINEAGE passes the same check, with one
    difference: its certificates' VALIDITY PERIODS are checked at the moment
    it confirmed the act its successor was enrolled on, not now. The lineage
    is the passkey that confirmed the act the anchor was itself enrolled on,
    then that passkey's own confirmer, and so on, back to the person's first,
    maintenance-enrolled passkey. A lineage that does not reach the first
    passkey within 32 steps anchors nothing.
    - **As of now** for every ancestor: the roots and the allowlist
      configured today, the Android hardware rules, and today's status list
      (which must be fresh). A certificate revoked on the status list breaks
      the lineage, whenever it was listed.
    - **As of its confirmation** for every ancestor: each certificate of its
      stored chain, and the root, must have been valid then. The time is the
      act's `asserted_at`, which the database sets at the assertion. An
      ancestor whose chain expired AFTER it confirmed still counts, so a
      first passkey's expiry does not stop the person's later hardware keys
      anchoring.
    - **A revoked passkey** on the lineage is still checked, and being
      revoked (`revoke-passkey`) does not disqualify it: it authorized its
      successor while it was live. So a backup key enrolled on an act a lost
      phone confirmed still anchors after the phone is revoked.
    - **The consequence of expiry.** A passkey whose chain has expired can
      still elevate and confirm acts. It no longer anchors. A passkey
      enrolled on an act it confirmed after the expiry never anchors either:
      its lineage holds a chain that was not valid at that confirmation. To
      recover, confirm the next `passkey.register` act with a passkey whose
      chain is still valid. If none is left, revoke every passkey of the
      person and enroll a first passkey again (`passkey-enroll` without
      `--act`, which 130 allows only once the person has no live passkey).
      How long real Android chains stay valid was not measured. Remotely
      provisioned intermediates may be short-lived; the API log names the
      certificate and its window (`reason=... was not valid at ...`).
- **The confirmation is re-verified.** The API re-verifies the act's
  recorded confirmation before taking the anchored path: the act's own
  challenge, the anchor's stored public key and the credential. The
  database cannot verify a signature, so a confirmation written with
  fabricated evidence anchors nothing.
- **Which path a ceremony takes.** The decision is made from the database
  rows at both the challenge and the finish, never from the stored ceremony
  state. Otherwise the act's enrollment is attested, exactly as with the
  setting off. The API log says why an anchor was refused (`refusal=` and
  `reason=`).
- **What the anchored ceremony records.** It ASKS for attestation
  (`direct`; a browser would otherwise strip a hardware key's statement) but
  needs none, and records the passkey one of two ways, or refuses it:
  - **`none`** for a synced passkey, or for any key whose attestation is not
    trusted under the configuration the API runs now: self attestation, a
    model not on the allowlist, a root that is not configured, or an Android
    key that fails the Android rules (a software-level key, `purpose` or
    `origin` only software-enforced, an unlocked or unverified boot, a
    KeyDescription outside the leaf, a backup-eligible credential) or has a certificate on a CURRENT status
    list. Such an attestation is dropped, as a browser drops it when asked
    for none, and logged at INFO. The passkey holds only through its anchor:
    it never anchors a further one, and it is revoked with its anchor.
  - **Attested** for a hardware key whose attestation IS trusted now (an
    allowlisted model, or an Android key under the Android roots, rules and
    status list). It is recorded exactly as the attested ceremony would
    record it (its format and model), stands on its own, may anchor in turn,
    and is NOT revoked with its anchor.
  - **Refused** for an Android key whose chain is trusted but whose standing
    cannot be checked, because the status list is older than 48 hours,
    missing, unreadable or malformed. It is not recorded `none` (that would
    hide the outage and give a backup that dies with its anchor). Refresh the
    list, then retry the enrollment link within its 15 minutes; after that,
    propose and confirm a new `passkey.register` act.

  So a backup hardware key for a lost phone can be enrolled with the setting
  on. Check `list-passkeys` afterwards: it must show the backup's format
  (`packed`, `tpm` or `android-key`), not `none`. A backup recorded `none`
  (its user declined the browser's prompt to share the key's make and model,
  or its model is not allowlisted) is revoked with the phone; enroll it again
  and allow the prompt, or enroll it with the setting off, which refuses an
  untrusted key outright.
  - A statement the WebAuthn library refuses, for any reason, is dropped and
    the passkey recorded `none`, exactly as the browser strips it when asked
    for none; so it is revoked with the phone like any other `none` backup.
    That covers a statement the library cannot verify at all (a
    StrongBox-level Android key, an unsupported format such as
    `android-safetynet`, the one-in-128 Android key with a leading zero byte
    in a coordinate) and one that fails verification (for example a bad
    signature). It grants nothing a client could not get by sending `none`.
    The enrollment finish answers `attestation_format` `none` with a non-null
    `anchored_by`, and the drop is logged at INFO with the library's reason.
    The attested path (the setting off) still refuses such a key.
    - The leading-zero case is random per key, not per device: a new key on
      the same device is attested about 127 times in 128. Such a backup
      recorded `none` can be replaced by one that stands on its own: revoke
      it (`revoke-passkey --id <backup> --reason <text> --apply`), propose
      and confirm a new `passkey.register` act, and enroll again. Its standing
      is never read, so while the status list is stale such a key lands
      `none` where a sibling key whose statement the library verifies is
      refused; check `list-passkeys` after a status list outage.
  - The anchored ceremony does not ask the authenticator to enforce the
    credential protection policy as the attested one does. User verification
    is still required at registration and at every assertion.
- **Two ceremonies on two devices: the anchor confirms the CREDENTIAL**
  (migration 387). On the anchored path the registration does not record the
  new passkey. It holds the credential PENDING on the enrollment: the finish
  answers `202` with `status` `pending_anchor` and a `fingerprint` (five
  groups of four hex digits over the credential's id and public key), and
  writes no passkey row, so a pending credential elevates and confirms
  nothing. From then on the enrollment refuses every other registration
  (`409 passkey_pending`): the first pending credential is final. The
  passkey that confirmed the act (the anchor, and only it) then asserts, with
  user verification, at `/elevate/enroll/<id>/anchor/challenge` and
  `/anchor/finish`, over a challenge that commits to the enrollment id, the
  pending credential's id and public key, and a server nonce. The API
  recomputes that challenge from the database rows, re-runs every anchor
  check above, and only then hands the assertion to the admission, which
  requires the anchor's signature counter to advance (under the anchor's row
  lock) and admits the pending credential (recorded from its stored
  columns). The admission writes a `platform.passkey_anchor_confirmed` row
  holding the anchor's assertion and the nonce it was verified against. The same 15-minute enrollment covers both ceremonies.
  - **The page.** The registering device's page shows the fingerprint and a
    "Confirm with my existing passkey" button (a security key, or a phone
    through the browser's cross-device prompt). The same link opened on the
    anchor's device shows the pending fingerprint and only the confirmation.
    Confirm only when the two fingerprints match. If the person's own
    registration was refused `passkey_pending`, someone else registered first:
    do not confirm; let the enrollment expire and confirm a new
    `passkey.register` act.
  - **What it refuses.** An anchor confirmation made for another pending
    credential or another enrollment does not verify. Another passkey of the
    same person cannot confirm. An anchor revoked, or no longer trusted,
    after the registration leaves the credential pending and unadmittable
    (`409 anchor_refused`). An anchor whose signature counter did not advance
    (a cloned anchor) is refused `403 counter_regressed` and audited as
    `platform.passkey_counter_regressed` with the enrollment id; the
    credential stays pending.
  - **Deploy order.** Apply 387 before the API binary that calls it. An older
    binary runs on 387 unchanged: it never holds a credential pending, so its
    anchored enrollments still complete in one ceremony until the new binary
    serves.
- **The response says which act anchored it.** The anchor confirmation's
  finish answers `anchored_by` with that act's id for a passkey recorded
  `none` on the anchored path. It is `null` on the attested path and for a
  passkey the anchored path recorded attested.
- **No completion on a revoked anchor.** Migration 200's insert guard records
  a passkey enrolled on an act only while the passkey that confirmed the act
  is live. It reads that passkey under a share lock, so a revoke and a
  completion that race are serialised. This applies to every act enrollment,
  attested ones included.
- **Revoking an anchor revokes what it anchored.** `revoke-passkey` on a
  passkey also revokes, in the same transaction, every live `none` passkey
  enrolled on an act it confirmed. On an armed database those are exactly
  the passkeys it anchored. They are stamped with the same login and the
  reason `anchor <id> revoked: <reason>`. An attested passkey enrolled on
  such an act stays live: it stands on its own attestation. That includes a
  backup hardware key the anchored ceremony recorded attested, and excludes
  one it recorded `none` (see above). This is the default, LOST-device mode.
- **Two revoke modes: lost or compromised.** Every `platform.passkey_revoked`
  audit row records which one revoked it, as `mode` (`lost` or
  `compromised`).
  - **Lost** (the default: `revoke-passkey --id <passkey> --reason <text>
    --apply`). Use it when the device is gone but nobody else can use it: it
    was lost, broken, or wiped. It revokes the passkey and the `none`
    passkeys it anchored, as above. Attested keys enrolled on acts it
    confirmed stay live, so the person keeps working with them.
    *Example:* a phone falls into a lake. Revoke it as lost. The person's
    backup security key, enrolled on an act the phone confirmed, keeps
    elevating, and confirms the `passkey.register` act for the next phone.
  - **Compromised** (`revoke-passkey --id <passkey> --reason <text>
    --compromised --apply`). Use it when someone else may have used the
    device or its passkey: stolen, unlocked out of the person's sight, or
    otherwise suspect. Whoever held it could have confirmed the
    `passkey.register` acts that enrolled further keys. It revokes the
    passkey and every passkey whose anchor lineage passes through it: each
    passkey enrolled on an act it confirmed, each enrolled on an act one of
    those confirmed, and so on, attested ones included. It never touches
    another person's passkeys. Every elevation any of them confirmed ends
    (`passkey_revoked`), and every unexecuted act they confirmed is voided,
    as for any revoke. It first locks the person's passkeys, waiting for
    any enrollment completing at that moment on one of their acts, and
    then walks the lineage; it locks and walks again until every passkey
    it reached is locked (migration 214), so a passkey that completed
    during the wait is revoked with the rest, and so is anything that
    completed under it meanwhile. A completion that starts later is
    refused. This holds only under READ COMMITTED, where each statement
    sees what committed before it: since migration 214 the revoke refuses
    to run under any other isolation level (SQLSTATE 25000, nothing
    revoked). `epigraph-operator` runs it at the connection's default
    level, so keep the maintenance DSN, role and database at READ
    COMMITTED (the PostgreSQL default). It prints one line per passkey
    reached (`depth=` 0 for the passkey named) and, without `--apply`,
    rolls everything back.
    It also works on a passkey already revoked: revoked passkeys are walked
    through, not revoked again, and anything still live below them is
    revoked. Afterwards the person enrolls a replacement on a
    `passkey.register` act confirmed with a passkey still live (one not
    enrolled through the compromised one), or, if none is left, through
    `passkey-enroll` without `--act` (the bootstrap).
    *Example:* a phone is stolen while unlocked. Revoke it as compromised.
    The backup security key enrolled on the phone's act is revoked too,
    because the thief could have enrolled it, and so is any key enrolled
    through that one. If the phone was first revoked as lost and only
    later found to be stolen, run the compromised revoke on it then: it
    sweeps what the lost revoke left.

**What remains, exactly.**
- **On the anchored path the anchor confirms the credential; on the attested
  path nothing does.** The act's confirmation commits to "register a passkey
  for this person, with this label and reason", not to a credential.
  - **Anchored path.** The second ceremony binds the enrollment to one
    credential: the anchor signs over the pending credential's id and public
    key, so a link holder's own credential is admitted only if the anchor's
    holder confirms it. A link holder who registers first still blocks the
    person's own registration on that link (`passkey_pending`) until the
    enrollment expires; that costs a new act, not a passkey. The person must
    compare the fingerprints before confirming: a confirmation of a
    credential they did not register admits it.
  - **Attested path** (the setting off, or an act whose anchor does not
    qualify). Whoever first opens the 15-minute `/elevate/enroll/<id>` link
    registers their own key, if it is an allowlisted or Android hardware key.
    That can be the maintenance-DSN holder who opened the enrollment, or
    anyone the link reaches.
  - **The request DSN.** A holder of the request DSN and a live enrollment id
    can call 387's admission definer directly: the database cannot verify a
    signature (see the planted-row case below).

  Hand the link only to the person, on the device that will hold the
  passkey. Check `list-passkeys` after each act enrollment.
- **Chains of acts.** A synced passkey can still confirm a `passkey.register`
  act. That act's enrollment runs the ATTESTED ceremony, so only a genuine
  hardware key registers on it. That hardware key never anchors, because
  its lineage holds the synced passkey. So the password-manager account
  cannot mint an anchor, through any number of acts.
- **Re-checked at use, for `packed`/`tpm`: the attestation statement.** The
  anchor's stored certificate chain is the authenticator model's, and what
  binds it to the anchor's key is the attestation statement: a signature by
  the model's certificate over authenticator data that carry the key. The
  row has writers besides the API's ceremony:
  - the maintenance DSN;
  - a holder of the REQUEST DSN with a live enrollment id. They can call
    124's `epigraph_complete_passkey_enrollment` directly, with a key, a
    stored credential and the format, AAGUID and backup-eligible columns of
    their choosing.

  So registration stores the statement (the authenticator's registration
  response) inside the row's stored credential, and every anchor check
  re-verifies it over the stored key, for the anchor and for every passkey
  on its lineage. A planted row that pairs a genuine, public model chain
  with the planter's own key carries no statement over that key (making one
  needs the model's attestation key, and another credential's statement
  attests another key), so it anchors nothing and counts as hardware on no
  lineage. An `android-key` row was never plantable this way: its leaf
  certificate must certify the credential's key, which must then assert.
  What a planted row still does is what its planter could already do: it
  elevates as the person (the enrollment-link threat above), and, recorded
  as non-`none`, it is NOT revoked with its anchor (the cascade deliberately
  spares attested rows, and the database cannot verify a statement). Hand
  enrollment links only to their person, and check `list-passkeys`.

  **Upgrading.** A `packed` or `tpm` passkey registered before statements
  were stored has none, and none can be recovered: after the upgrade it
  still elevates and confirms acts, but it no longer anchors an anchored
  enrollment or counts on a lineage. That includes a person's first,
  maintenance-enrolled passkey, the root of every lineage, so a hardware key
  enrolled later on an act it confirmed does not anchor either (its lineage
  holds the old passkey, revoked or not). For a person who needs the
  anchored path: revoke their live passkeys (`revoke-passkey`), enroll their
  hardware key again through the bootstrap (`passkey-enroll` without
  `--act`), and enroll further passkeys on acts that key confirms. With the
  anchored setting off, nothing changes. The statement is re-verified under
  the CURRENT relying-party configuration, so changing the origin (even
  under the same rp id) stops `packed`/`tpm` anchors the same way, and so
  can a `webauthn-rs` upgrade that narrows its default algorithm list or
  tightens its registration checks: re-run the anchor tests
  (`cargo test -p epigraph-passkey --test anchor_trust`) on such an upgrade.

**The accepted cost.** Once a synced passkey is registered, an elevation (and
every admin-act confirmation) is only as strong as the password-manager
account that holds it: whoever controls that account can elevate as the
person. Revoking the synced passkey (`epigraph-operator revoke-passkey`)
ends that, and ends any elevation it confirmed. So does revoking its anchor,
which revokes it.

**Operator steps.**

1. **Migrate 200** (`epigraph-migrate`, migration DSN). It adds the
   enrollment page's reader of an act enrollment's anchor and its lineage,
   the act-confirmer insert guard, the anchored-revoke cascade and the
   compromised revoke. It re-states ONE earlier body: 124's passkey audit
   trigger function, whose revoke rows gain `mode`. Then deploy
   `epigraph-tenancy-backfill` and `epigraph-operator` from the same commit;
   `verify` checks the four functions' owner, the reader's grant to
   `epigraph_app` and that `epigraph_app` cannot call the compromised
   revoke. The guard and the cascade apply whatever the settings say.
   **Migrate 214** after it (any time; no binary depends on it). It
   re-states the compromised revoke to refuse any isolation level but READ
   COMMITTED and to lock every passkey it walks. Before it, confirm the
   maintenance DSN runs READ COMMITTED: `SHOW transaction_isolation` on
   that DSN prints `read committed`. Otherwise `revoke-passkey
   --compromised` is refused (25000) until the setting is fixed.
2. **The status list.** Install the refresh job and its timer with the
   `OnFailure=` alert, and the age check under your monitoring (both above).
   Run the job once, then run the age check: it must print `android
   attestation status list OK`. Trigger the alert once (for example, run the
   alert unit by hand) and confirm it arrives. Set
   `EPIGRAPH_WEBAUTHN_ANDROID_KEY_STATUS_FILE` to the file.
3. **The Android roots.** Write Google's hardware attestation root
   certificates to a PEM file the API unit can read (one or more
   `-----BEGIN CERTIFICATE-----` blocks). Google publishes them in the
   Android key attestation documentation, and as a JSON array at
   <https://android.googleapis.com/attestation/root>. Do NOT include Google's
   software attestation root. Set `EPIGRAPH_WEBAUTHN_ANDROID_KEY_CA_FILE` to
   that file.
   **The CA-file overlap hazard.** An earlier configuration may have
   allowlisted Android: a Google root in
   `EPIGRAPH_WEBAUTHN_ATTESTATION_CA_FILE` with an Android AAGUID in
   `EPIGRAPH_WEBAUTHN_AAGUIDS`. Remove that root and that AAGUID IN THE SAME
   CHANGE: a root in both files stops the server at boot (exit 1). Keep the
   allowlist for security keys, or unset BOTH of its variables when no
   security-key model remains, to accept Android keys only.
4. **The anchored setting** (only if a synced second passkey is wanted): set
   `EPIGRAPH_WEBAUTHN_ALLOW_SYNCED_ANCHORED_PASSKEY=1`.
5. **Restart the API.** The boot line `passkey relying party configured`
   shows `software_attestation=false` and `synced_anchored=true|false`, and
   the next line, `Android attestation status list`, shows the file's
   `age_hours=` and `entries=` (a WARN past 24 hours). A configuration error
   exits 1 with the variable named.
6. **First passkey**, on the phone: `epigraph-operator passkey-enroll
   --person <agent> --reason <text> [--label <device>] --apply`, then open
   the printed `/elevate/enroll/<id>` path on the phone. `list-passkeys`
   shows it as `android-key`.
   - A first passkey must be device-bound. A synced passkey offered by the
     phone (its password manager's) is refused with "not truly bound to
     hardware" or "this one is backup-eligible", whatever either setting
     says. Choose the device's own key.
   - A phone whose attestation is software-level is refused with "not
     attested as hardware-backed". So is one with a certificate on the
     status list ("is REVOKED" / "is SUSPENDED"). A stale status file
     refuses with "older than the 48h maximum", a missing one with "cannot
     be read"; both add "refused until the operator refreshes it". The same
     holds for an Android backup on the anchored ceremony.
   - About one Android key in 128 is refused by the WebAuthn library with
     "The COSEKey contains invalid ECDSA X/Y coordinate data" (a coordinate
     with a leading zero byte). A retry creates a new key and passes.
7. **Second (synced) passkey.**
   1. Elevate with the phone.
   2. Propose `passkey.register` with
      `{"person": <agent>, "label": <name>, "reason": <text>}`
      (`POST /api/v1/admin/acts`).
   3. Confirm it at `/elevate/act/<id>` WITH THE PHONE (a confirmation by a
      synced passkey anchors nothing).
   4. Run `epigraph-operator passkey-enroll --person <agent> --reason
      <same text> --label <same name> --act <id> --apply`.
   5. Open the printed path, yourself, in the browser where the password
      manager runs.
   The finish answers `anchored_by`. If the enrollment ran the attested
   ceremony instead, the API log says why (`refusal=`, `reason=`).

**Rollback.**
- **The anchored setting.** Unset `EPIGRAPH_WEBAUTHN_ALLOW_SYNCED_ANCHORED_PASSKEY`
  and restart; later passkeys are attested again. A synced passkey registered
  meanwhile stays live until `revoke-passkey` on it or on its anchor.
- **The Android roots.** Unsetting `EPIGRAPH_WEBAUTHN_ANDROID_KEY_CA_FILE`
  (and with it `EPIGRAPH_WEBAUTHN_ANDROID_KEY_STATUS_FILE`) stops new Android
  enrollments. It also stops, at once, because anchors and their lineages are
  re-verified against the current roots:
  - every Android passkey ANCHORING;
  - every other anchor whose LINEAGE holds an Android passkey, revoked or
    not: for example a security key enrolled on an act a phone confirmed, or
    any later key of a person whose first passkey was a phone. The API logs
    them as `refusal=lineage_not_attested`, and their enrollments run the
    attested ceremony instead.

  Registered Android passkeys keep asserting. The same holds for an AAGUID
  removed from the allowlist or a root replaced: every anchor whose own chain
  or lineage depends on it stops anchoring. Synced passkeys already anchored
  stay live; revoke them, or their anchors, to remove them.
- **Migration 266.** `docs/runbooks/266-undo.sql` on the migration DSN
  restores 214's body of the compromised revoke (no binary to roll back
  first; the `epigraph.compromised_revoke_max_passes` setting is ignored
  again). Run it BEFORE `214-undo.sql`.
- **Migration 214.** `docs/runbooks/214-undo.sql` on the migration DSN
  restores 200's body of the compromised revoke (no binary to roll back
  first). Run it BEFORE `200-undo.sql`.
- **Migration 200.** Run `docs/runbooks/200-undo.sql` on the migration DSN,
  only after no unit runs with the anchored setting on and `epigraph-operator`
  is rolled back to a build without `--compromised`. It drops the reader, the
  insert guard, the cascade and the compromised revoke, and restores 124's
  audit body (later revoke rows carry no `mode`). After the undo, revoking
  an anchor no longer revokes what it anchored.

### Elevation tickets and sessions (migration 125) — deploy order and rollback

The database half of elevation:
- `elevation_tickets`: a request to elevate, asserted once by a passkey
  ceremony;
- `elevation_sessions`: a confirmed, read-only elevation of at most 15
  minutes, bound to one refresh family of the human and to the live
  assignment of an `elevates` role;
- `epigraph_is_elevated()`.

It is INERT on its own. No session is live until migration 132 opens 125's
gate (`epigraph_elevated_access_ready()`, which ships answering false) AND the
serving build declares that it writes the log (see "two keys" in the 126
section).

1. **Migrate 125** (`epigraph-migrate`, migration DSN), after 124. Two new
   tables, their triggers and policies, new functions, and five new AFTER
   UPDATE triggers on existing tables (`role_assignments`, `human_operators`,
   `refresh_tokens`, `oauth_clients`, `person_authenticators`). They end a
   live elevation when:
   - its assignment is revoked;
   - its holder's registration is revoked;
   - its refresh family is revoked for any reason but a rotation (reuse,
     RFC 7009, a denied refresh, a client-wide revoke);
   - its client leaves `active`;
   - the passkey that confirmed it is revoked. `epigraph-operator
     revoke-passkey` is therefore also a way to end a live elevation that the
     passkey opened.

   To end sessions without taking anything else away, run `epigraph-operator
   end-elevation (--session <id> | --person <agent>) --reason <text> --apply`
   on the maintenance DSN. Each end is audited as `platform.elevation_ended`,
   with the reason as `operator_reason`. `epigraph-operator list-elevations
   [--person <agent>] [--live]` finds them. There is no backfill, and nothing
   existing changes shape. Binaries built before it are unaffected (they call
   none of it).
2. **Deploy** `epigraph-tenancy-backfill` built from the same commit. `verify`
   then checks the 125 definers' owner and grants. It FAILS while a
   non-superuser member of `epigraph_maintenance` may CREATE in schema
   `public`, for example through the PUBLIC grant that a cluster upgraded
   from before PostgreSQL 15 keeps. Run the `REVOKE` it prints.

**Rollback.** First roll back every binary that calls a 125 function: any
`epigraph-api` serving the elevation ceremony or the elevate grant, and every
binary that resolves an elevated viewer. Undo first any later migration whose
row policies read `epigraph_is_elevated()`; `docs/runbooks/125-undo.sql`
refuses while one does. Then run `docs/runbooks/125-undo.sql` on the
migration DSN, in one transaction. It reports how many tickets and sessions
it drops (live sessions counted), and drops the five end triggers, both
tables and every 125 function. The `platform.elevat*` audit rows stay
(history), and so does 125's `_sqlx_migrations` row. Re-introducing
elevation is a new migration. **Run 125-undo before 124-undo**: 125's tables
reference `person_authenticators`, so 124-undo cannot run while they exist.

### The elevated viewer (no migration) — the five session settings, deploy order and rollback

Two binaries RESOLVE an elevated viewer: `epigraph-api`, for a token carrying
an elevation claim (minted only by the elevate grant), and
`epigraph-mcp-full`, the same over HTTP and never over stdio.
- An elevated viewer is built only after migration 125's
  `epigraph_elevation_live` answers for a live session of that principal on
  that refresh family.
- It reads with the always-true fragment on the APPLICATION role, so until a
  migration adds row policies that read `epigraph_is_elevated()`, it reads
  exactly what an ordinary viewer reads.
- It writes nothing: `begin_as` refuses it, with HTTP 403
  `ELEVATED READ-ONLY` or MCP `INVALID_REQUEST`.

**A unit on a privileged DSN never elevates.** Migration 125 answers "no live
session" in these cases:
- to a login that skips row security (a superuser or a BYPASSRLS role);
- to a member of `epigraph_maintenance`;
- to a connection that RUNS AS a superuser or BYPASSRLS role through a role
  switch (`SET ROLE`, a DSN's `options=-c role=...`, or a per-login
  `ALTER ROLE <login> SET role`).

Such a unit serves every elevated token with the principal's ordinary scoped
viewer. The boot posture checks (`epigraph_bypass()`, the row-security
probe) read the LOGIN only, so they do not flag a role switch. Elevation
refuses one anyway, and a request DSN should carry no role switch at all.
That holds whether or not the operator binding is armed: without it, the
always-true elevated fragment, on a login no row policy narrows, would read
and decide writes on every tenant's rows. Elevation is therefore only ever
served by a unit on the application-role DSN.

Every `ScopedPool` binary stamps FIVE session settings per checkout and
clears all five on release: the tenancy three plus `epigraph.elevation_id`
and `epigraph.family_id`, which are EMPTY for every viewer that is not
elevated (section 6). That covers the API, both MCP transports,
`decompose_claims`, the operator and maintenance CLIs, and the job drain.
Only a binary that RECORDS every elevated access declares the per-access
recorder (`epigraph.access_recorder`; see "two keys" in the 126 section, and
the 127 section). `epigraph-api` declares it, through its response layer.
`epigraph-mcp-full` declares it on its HTTP transport (`--listen`), through
its tool-call wrapper. Every other binary listed here, and the MCP server on
stdio, never elevates a request on any database.

1. **Migrate 125 first** (above). A binary built with the elevated viewer, on
   a database without 125, still serves: a failed liveness check is logged
   and the request is served UNELEVATED.
2. **Deploy** the binaries in any order. Binaries built before the elevated
   viewer stamp three settings and never elevate. The two other settings read
   empty to them, which means "not elevated".
3. **Connector mode stays OFF.** `epigraph-mcp-full` elevates a request with
   no elevation claim (a connector-mode session found by its family) only
   when `EPIGRAPH_MCP_CONNECTOR_ELEVATION=on`. Leave it unset: the
   connector's refresh-family scope is an open operator question, and until
   it is decided only the CLI elevate path elevates. Any other value leaves
   it off.

**Rollback.** Redeploy the previous binaries; there is no data to undo. Roll
these binaries back BEFORE running `125-undo.sql`.

### The elevated read arms (migration 126) — deploy order, lock plan and rollback

Migration 126 gives every owner-isolated table (and the agent, group, derived
and edge tables) an elevated READ arm and an elevated WRITE refusal: a
PERMISSIVE `<t>_elevated_read` and RESTRICTIVE `<t>_elevated_no_insert` /
`_update` / `_delete`, all `TO epigraph_app` and all reading
`epigraph_is_elevated()`. The two audit tables get the read arm only, and the
retired (T-DROP) tables get the refusals only. This is the migration that
lets an elevated session read other people's rows, and it also makes the
database, not only `begin_as`, refuse that session's writes. For every
session that is not elevated nothing changes: the arm is false and every
refusal is true.

**Known limit (forged confirmations).** The database cannot verify a
WebAuthn signature, so a holder of the application DSN can forge an
elevation confirmation. For most rows that reads nothing the DSN could not
already read by stamping a principal and a group, but an elevated read arm
also admits rows no stamp reaches (for example a `recall_events` row whose
agent was deleted). Before the first real elevation, run the offline
confirmation verifier, and confirm that only the request units hold the
application DSN.

**THE GATE: no elevation session is live until the per-access elevation log
ships, and the database enforces it.** 126 is what lets an elevated session
read other people's private rows. The design requires every such read to be
recorded, fail-closed (a response whose access cannot be recorded is not
sent), in a log the SUBJECT can read ("an administrator read your group's
rows at T, for reason R"). That log is migration 127.
- `epigraph-migrate` (the supported path) applies every embedded migration
  up to the binary's head, in version order, and takes no target, so a
  prose "hold 126" could not keep 126 off a database.
- Migration 125 therefore holds the line itself.
  `epigraph_elevated_access_ready()` ships answering `false` and is part of
  the one liveness test. Before 132, no session is elevated,
  `epigraph_elevation_live` answers no session, and the grant-mode
  redemption refuses, whatever was applied. A ceremony still confirms and
  audits its session (`platform.elevated`); the session just never reads.
- Only a migration opens the gate, by replacing that function with its own
  readiness test. That migration is 132.
- There is no operator switch, and the function must not be replaced by
  hand.

What stops a hand replacement is NOT ownership alone. Replacing a function
takes CREATE on its schema AND its ownership. The application role owns
nothing, but the gate (and every elevation definer) is owned by
`epigraph_maintenance`, so a member of it has the ownership half. The barrier
for the maintenance DSN is therefore that it is a NON-superuser member of
`epigraph_maintenance` holding no CREATE on schema `public`. PostgreSQL 15
and later grant PUBLIC no CREATE there, but a cluster upgraded from an older
default keeps the old grant, and a superuser passes every check. Before the
first real elevation, `epigraph-tenancy-backfill verify` must pass (it fails
while a non-superuser maintenance role may CREATE in `public`, and names the
`REVOKE`), and the maintenance DSN must not be the superuser.

**AND THE SERVING BUILD MUST RECORD: two keys, not one.** The gate is opened
by a migration, but the log is written by the binaries (the API's response
layer and the MCP tool-call wrapper). A database function cannot tell
whether the process serving a request writes the log.
- So 125 also requires each connection to DECLARE the recorder: the session
  setting `epigraph.access_recorder` = `on`, stamped once per connection by a
  build that records. `epigraph_is_elevated()` and `epigraph_elevation_live`
  answer "not elevated" without it.
- Only a recording build declares it (see the 127 section for which
  binaries). A unit rolled back to, or left on, a build without the log
  therefore never elevates, even on a database whose gate is open. The API
  and MCP units need not be upgraded in lockstep.
- The grant-mode redemption does not check the declaration: a token it
  mints elevates nothing until a declaring unit resolves it.
- What the two keys do NOT cover: a holder of the application DSN can set
  any session setting (see "Known limit" above). Behind a transaction-mode
  pooler the per-connection declaration does not survive, so elevation fails
  closed there.

1. **Deploy the elevated-viewer binaries first** (the section above), and
   migrate 125 before them. Without them nothing stamps an elevation, so the
   arms do nothing. Before 132 no session is elevated at all, on any unit,
   so 126 widens nothing in either order. Once both keys open, a session on a
   unit without 126 reads only its own groups, and a unit on a privileged DSN
   still never elevates. Neither order is unsafe: what keeps 126 from
   widening a read before the per-access log is the enforced gate above.
2. **Migrate 126** (`epigraph-migrate`, migration DSN) under the lock plan.
   `CREATE POLICY` takes ACCESS EXCLUSIVE on its table, so it waits for every
   open reader of that table. The file arms ONE table per committed block
   with a 3 s lock timeout (about 35 tables, in the order the file lists
   them).
   - Stop the timers and confirm that no transaction is older than a few
     seconds (`SELECT max(now() - xact_start) FROM pg_stat_activity WHERE
     state <> 'idle'`), outside the backup windows.
   - PostgreSQL prints `WARNING: there is no transaction in progress` once
     per table. That is expected.
   - A lock timeout (SQLSTATE `55P03`) fails the migration at one table, with
     the tables before it armed and NO `_sqlx_migrations` row. Re-run the
     migration: it is idempotent and resumes. An API booting with
     `EPIGRAPH_MIGRATE_ON_BOOT` set would retry it too, but prefer the
     explicit `epigraph-migrate` run, under the lock plan.

**Rollback.** No binary names these policies, so nothing must be rolled back
first. Run `docs/runbooks/126-undo.sql` on the migration DSN. It uses the
same per-table, resumable form, with one `WARNING` per table under `psql`.
Its `_sqlx_migrations` row stays, and re-arming is a new migration. **Run
126-undo before 125-undo**: 125-undo refuses while any policy reads
`epigraph_is_elevated()`. Undoing 126 while a session is live narrows that
session's reads back to its own groups, and leaves its write refusal to
`begin_as` alone.

### The elevated-access log (migration 127) — deploy order and rollback

Migration 127 adds `elevated_access`, the per-access log of elevated reads,
and its recorder `epigraph_record_elevated_access`. There is one row per
elevated request, holding:
- the session, the person, the role assignment and the session's reason;
- the route or tool;
- the request's ids and filters, and the response's row count;
- the owner groups of the private rows the response named that the reader
  could not read unelevated.

The database decides the groups; the serving process only hands over the
ids its response named. A live ADMIN member of a named group reads the row,
and holders of a `reads_audit` role read the whole log through
`epigraph_elevated_access_audit`. The log is append-only for every login.

**Operator-hidden evidence.** An elevated session that reads claims may read
their evidence, including rows hidden with `epigraph-operator hide-evidence`.
This is an interim rule, to be revisited before a second person is invited.
Every such read is recorded against the hidden row's owning group (the hiding
operator's), whose admin sees it in the log.

**It does NOT open the gate.** 125's gate waits on more than the log: 125's
header lists the conditions under "OPENING IT WAITS ON MORE THAN THE
RECORDER". One of them is the API's refusal of elevated non-GET requests,
described below. After 127 and before 132, no session is live on any
database, and every recorder call is refused (`ELV07`) because no connection
is elevated.

1. **Migrate 127** (`epigraph-migrate`, migration DSN), after 126. One new
   table (FORCE row security; the application role reads only), its two
   guard triggers and two policies, and five new functions. Nothing existing
   changes. Binaries built before it are unaffected (they call none of it).
2. **Deploy** `epigraph-tenancy-backfill` built from the same commit.
   `verify` checks the 127 definers' owner and grants.
3. **Deploy the recording binaries** after 127, in any order. The gate keeps
   every session not live until 132.
   - `epigraph-api` RECORDS. Its authenticated router carries a route layer
     for every request whose viewer resolved ELEVATED:
     - it buffers the response (at most 64 MiB) and collects every id it
       names;
     - it calls the recorder on its own transaction, stamped with that
       elevation, BEFORE the response leaves. If recording fails, the client
       gets a 500 and none of the body;
     - its pool is built by `ScopedPool::connect_recording_elevated_access`,
       so its connections declare the recorder;
     - the viewer extractor refuses an elevated viewer to any request the
       layer does not wrap. The two elevation routes (open a ticket, end an
       elevation) act as the person, not as the elevation, so they are never
       recorded;
     - a token without an elevation claim pays nothing.
   - `epigraph-mcp-full` RECORDS on its HTTP transport (`--listen`):
     - for a request that may be elevated, `call_tool` resolves the viewer
       once, at dispatch;
     - if the viewer is elevated, the tool's result (or its error) is
       recorded before it is returned, and a recording failure replaces it
       with an internal error;
     - if it is not elevated, the token's claim and family are stripped
       before the tool runs;
     - its HTTP pool is built by `connect_recording_elevated_access`. On
       stdio (no token, never elevated) it keeps the non-declaring pool.

     The MCP read tools read on a connection stamped from the request's
     viewer, so an elevated MCP read is widened by 126's arms, as a REST read
     is, and recorded. A FEDERATED tool is refused to an elevated request at
     dispatch (`ELEVATED READ-ONLY`), before it would be proxied, so no
     extension receives an elevated call and none has one to record.
   - A build without the recorder declares nothing and never elevates: it
     would serve an elevated token unelevated.

**Rollback.** Roll back first every binary that records (the builds that
declare the recorder). Without the recorder function they refuse every
elevated request, which is safe but noisy. Then run
`docs/runbooks/127-undo.sql` on the migration DSN, in one transaction. It
copies every log row into `security_events` as a `platform.elevated_access`
event, so the subjects' record outlives the table, then drops the table and
every 127 function. Its `_sqlx_migrations` row stays: re-introducing the log
is a new migration. **Run 127-undo before 126-undo and 125-undo**, because
the log's rows name 125's sessions.

### The admin-scope arming switch (migration 128) — shipped unarmed

Migration 128 adds `admin_scope_enforcement`, a single row that says whether
the admin-only scopes (`claims:admin`, `clients:admin`, `entity-types:write`,
`groups:admin`, `instance:admin`) are STANDING authority (unarmed, the
shipped state) or reachable only through elevation (armed). Applying it
changes no mint, route or CLI outcome, because everything reads the switch
and finds it unarmed.

1. **Migrate 128** (`epigraph-migrate`, migration DSN), after 127. One new
   table, with no row security: the application role reads only, and the
   maintenance role may change `armed` and `reason` only. Its guard and audit
   triggers, and five functions (two of them the triggers'). Nothing existing
   changes. Binaries built before it never read it, and a binary built with
   it reads a database WITHOUT it as unarmed, so the deploy order between the
   two is free.
2. **Deploy** `epigraph-tenancy-backfill` built from the same commit.
   `verify` checks the 128 definers' owner and grants.
3. **Deploy** `epigraph-api`, in any order with the migration. Its token
   endpoint builds every token's scopes through ONE mint chokepoint
   (`oauth::scopes::grantable`). That covers the authorization-code
   exchange, the refresh grant, client credentials (agent and service), an
   external provider's assertion grant, the browser redirect exchange and the
   elevate grant.
   - When a token would carry an admin-only scope, the chokepoint reads the
     switch. Unarmed, the scope is kept and one
     `oauth.admin_scope_would_strip` event is recorded (per client per hour).
     Armed, the scope is stripped.
   - A database without 128 counts as unarmed. A switch the application role
     cannot read strips (fail closed).
   - The elevate grant is unaffected either way (read scopes plus
     `platform:admin`). A token without an admin-only scope never reads the
     switch.
   - The paths that hand scopes OUT follow the same switch. Client approval
     refuses an admin-only scope (403) while the switch is armed or cannot be
     read, and never grants `platform:admin`; from migration 188 on, approval
     is maintenance-only (section 8). Registration (`POST /oauth/register`),
     which grants a fixed set whatever it is asked, refuses (400) a request
     that names an admin-only scope while armed.

**Every change is audited.** Arming and disarming are maintenance acts with a
reason. Each writes one `platform.admin_scopes_armed` or
`platform.admin_scopes_disarmed` security event, whether it came from the
setter (`epigraph_set_admin_scope_enforcement`) or from a direct UPDATE on
the maintenance DSN. No login can insert the row again or delete it.

**Arming is NOT part of the deploy.** It is a separate operator step. Do it
after the consumers that rely on a standing admin scope have moved off it,
and after the would-strip measurement (`oauth.admin_scope_would_strip`
events, at most one per client per hour, written while unarmed) has read zero
for a soak window. `epigraph-operator arm-admin-scopes --reason TEXT` on the
maintenance DSN prints the switch and what would change, and `--apply` arms.
While armed, `epigraph-operator grant-client-scope` refuses too
(`revoke-client-scope` still works).

**Rollback.** Disarming is the first rollback and needs no DDL:
`epigraph-operator disarm-admin-scopes --reason TEXT --apply`. To remove the
switch itself, run `docs/runbooks/128-undo.sql` on the migration DSN, in one
transaction. If the switch is armed, it first disarms it through the table's
own audit (reason `128-undo`), then drops the table and every 128 function.
The events stay. Run it AFTER `129-undo.sql` (129's policies call
`epigraph_admin_scopes_armed()`, so 128-undo refuses while they exist) and
before 127-undo.

A disarm is reversible for the refresh chains minted while armed. A chain
stores its CONSENTED scopes (`oauth::scopes::chain_scopes`), not the
chokepoint's output, so an admin-only scope stripped from the access token
at the first mint comes back at the chain's first refresh after the disarm.
A chain minted by a binary that stored the stripped set stays without it.
Its holder re-consents: a new authorization-code grant, or a fresh
`client_credentials` grant for a service or agent.

### The standing admin read arms follow the switch (migration 129)

Migration 129 rewrites the four read policies that carry a STANDING
instance-admin arm: `security_events_read`, `privatization_audit_read`,
`privatization_plans_read` and `privatization_plan_items_read`. The arm that
answered `epigraph_is_instance_admin(principal)` (a live custodian
assignment, 123) answers `CASE WHEN epigraph_admin_scopes_armed() THEN
epigraph_is_elevated() ELSE epigraph_is_instance_admin(principal) END`.
Every other conjunct is unchanged, the plans' group-admin conjunct included.
Unarmed, every read is exactly as before. Armed, a custodian reads the whole
actor log, and the plans and audit of the groups it administers, only while
ELEVATED. Arming stays one row change (`arm-admin-scopes --apply`), never
policy DDL.

1. **Migrate 129** (`epigraph-migrate`, migration DSN), after 128. It is
   policy DDL on `security_events` (busy) and the three privatization tables,
   in ONE transaction with a 3 s `lock_timeout`. Apply it outside the backup
   windows, with the timers stopped and no transaction older than a few
   seconds (the 126 lock plan, smaller). A lock timeout rolls the whole file
   back; re-run it. Older binaries are unaffected (the policies are the
   database's), so the order against the binaries is free.

**Rollback.** `docs/runbooks/129-undo.sql` on the migration DSN, in one
transaction, recreates the four bodies exactly as 083 and 087 left them. Run
it BEFORE `128-undo.sql`. If migration 169 is applied, run
`docs/runbooks/169-undo.sql` before it (169 recreates `security_events_read`
again). On an ARMED database 129-undo returns the standing custodian reads at
once; disarm first if that is not intended.

### An elevated token writes through no API route (no migration)

`epigraph-api` refuses every request whose token CARRIES an elevation claim
(`elv`, minted only by the elevate grant), before routing reaches the
handler. The exceptions are the methods `GET`, `HEAD` and `OPTIONS`, and the
routes on `middleware::elevated_access::ELEVATED_NON_GET_ALLOWLIST`:
- the two elevation routes (open a ticket, end an elevation), which act as
  the person;
- the POST routes that only read: `/api/v1/search/semantic`,
  `/api/v1/graph/query`, `/api/v1/triples/query` and
  `/api/v1/embeddings/neighborhood-density`.

The refusal is 403 `ELEVATED READ-ONLY`. It names `epigraph-operator` on the
maintenance DSN as the place where admin writes (client approval, entity
types, privatization acts) run while elevated. The check is keyed on the
claim, not on a live session: an elevate-grant token is read-only for its
whole life. So a write route that checks no scope and writes on the unscoped
pool (`assess`, `refine_frame`, `submit_evidence`) never runs for one, and
the check costs no database round trip. Nothing changes for a token without
the claim.

This is the API half of the recorder gate's opening conditions (125's
header). The gate itself stays CLOSED until migration 132.

Deploy: with `epigraph-api`, in any order; no migration. Rollback: the
previous binary.

### The admin-scope check chokepoint (no migration)

Every scope check follows migration 128's switch. That means
`epigraph_auth::AuthContext::has_scope`, which `check_scopes`, the API's
`RequireScope*` extractors and the MCP server's `SCOPE_MAP` gate all go
through. The API's bearer middleware and the MCP server's dispatch read the
switch for every authenticated request, through a per-process cache. The
cache lasts 10 s. A database without 128 reads unarmed. A switch that cannot
be read counts as armed for that request, and the error is not cached.

- **Unarmed**: every scope counts as the token says.
- **Armed**: an admin-only scope (`claims:admin`, `clients:admin`,
  `entity-types:write`, `groups:admin`, `instance:admin`) counts only on an
  ELEVATED request. A token minted before arming that still carries one is
  treated as lacking it at once (no re-mint needed), on REST and on MCP.
  Since elevation refuses every write, the admin WRITE surfaces (client
  approval, entity-type registration, the privatization acts, the MCP admin
  tools) are maintenance-CLI-only once armed.
- **The MCP `--allow-unauthenticated-http` listener**: its injected context
  carries `claims:admin` (when its scope map lists it). Armed, that scope is
  absent there too, so the listener's admin tools refuse. That is expected:
  arming ends standing admin authority everywhere.
- `platform:admin` (the elevate grant's scope) counts only while its
  elevation is live.

Deploy: with `epigraph-api` and the MCP binaries, in any order; no
migration. A binary without the chokepoint ignores the switch for checks
(the mint still strips while armed), so arm only after every request unit
runs a build with it. Rollback: disarm (`disarm-admin-scopes --apply`), then
the previous binaries.

### MCP `sudo` / `unsudo`, and who the tool list shows them to (no migration)

`epigraph-mcp-full` serves two tools over its HTTP transport:

- **`sudo(reason)`** opens a CONNECTOR-mode elevation ticket for the calling
  token's own principal, client and refresh family, and returns ONLY the
  ceremony page's URL (`<EPIGRAPH_PUBLIC_BASE_URL>/elevate/<ticket>`). The
  person opens it on the device that holds their passkey. Once confirmed,
  every later request on that refresh family resolves elevated (read-only,
  recorded) for at most 15 minutes. No token, secret or session id is
  returned, and the token endpoint never redeems a connector ticket.
- **`unsudo()`** ends that family's live elevation at once
  (`ended_reason = 'unsudo'`).

Who may use them is decided by the database (migration 125's ticket
definer): a registered human holding a live assignment of an elevating role,
with a live passkey, on a live family of its own human client. Agents never
can, and over stdio both tools refuse.

**Connector mode is OFF by default.** `sudo` is served only when
`EPIGRAPH_MCP_CONNECTOR_ELEVATION=on` (see "The elevated viewer"). Otherwise
it refuses and names the CLI elevate path, which is the served path:
`POST /api/v1/elevation/tickets`, the ceremony, then
`grant_type=urn:epigraph:grant:elevate` at `/oauth/token`. `unsudo` is served
either way, because ending only narrows. `sudo` also needs
**`EPIGRAPH_PUBLIC_BASE_URL`** in the MCP server's environment (the API's
public origin, where the ceremony page is served); unset, `sudo` refuses.

**The tool list is per caller.** `tools/list` and the `list_mcp_tools` tool
give the same answer:

- `sudo` is listed over HTTP only to a principal that holds a live elevating
  role, and only while connector mode is on. `unsudo` is listed to such a
  principal. The check is one subject-bound database read, made only for a
  human client's token that names its principal. stdio lists neither.
- An admin-only-scoped tool is listed only where the scope gate would admit
  it (`AuthContext::has_scope`). Unarmed, that is a token carrying the scope.
  Armed, it is only an elevated request.
- `GET /api/v1/mcp/tools` (REST) applies the same admin-tool rule and never
  lists `sudo`/`unsudo`. The API cannot see an MCP listener's connector
  switch; an MCP connection lists them to a holder itself.

Deploy: `epigraph-mcp-full` (HTTP units, and fleet and stdio images) and
`epigraph-api`, in any order; no migration. Leave
`EPIGRAPH_MCP_CONNECTOR_ELEVATION` unset until the connector's refresh-family
scope is decided. Rollback: the previous binaries. An open connector ticket
expires in 5 minutes. A live connector session ends at its expiry (at most 15
minutes), or at once with `epigraph-operator end-elevation` on the
maintenance DSN.

### Pending admin acts (migration 130) — the confirmation requirement, deploy order and rollback

A custodial write by a person who holds a passkey is bound to that person's
passkey assertion over the write's exact arguments:
1. an elevated session PROPOSES the act;
2. a passkey of its proposer CONFIRMS it, through a ceremony over the act's
   content;
3. the maintenance verb EXECUTES it with `--act <id>`, consuming it in the
   write's own transaction.

The rule lives in the table guards, so a direct maintenance statement meets
it too.

**What it means for the maintenance verbs (`ELV10`).** Once the acting
person holds a LIVE passkey, the verb without `--act` is refused:

- `grant-role` whose `--granted-by` holds a passkey;
- `end-role-assignment` while ANY live custodian holds a passkey (an end
  names no actor, so a confirmation is required whenever one is available);
- `custodial-supersede` whose `--actor` holds a passkey;
- `passkey-enroll` of a person who already holds a passkey (a further
  passkey comes from a confirmed `passkey.register` act of that person).

**The bootstrap.** No grantor, or a grantor with no passkey, writes
unconfirmed. Every `platform.role_granted` / `role_ended` / `custodial_act`
row says `confirmation` (`none` or `passkey`, with the act and its
elevation). The privatization custodial acts have no act kind yet and record
without one.

**With `--act`**, each verb rebuilds the act's arguments from its own flags.
It refuses before writing (exit 1, the act unspent) when the act is not that
act: another kind, not confirmed, executed already, expired (an act lives 30
minutes), other arguments, or another actor. A dry run spends nothing.

**The break-glass.** `epigraph-operator revoke-passkey` (audited) of a lost
or suspect passkey lifts the requirement for its holder, and voids every
unexecuted act it confirmed. For a suspect passkey use `--compromised`
(migration 200), which also revokes every passkey enrolled through it. Proposing an act needs a LIVE elevation, and no
elevation is live until migration 132 opens the recorder gate. The act API
that proposes and confirms is migration 131. Until both are deployed, a
custodian who holds a passkey makes these writes only after revoking it.

1. **Migrate 130** (`epigraph-migrate`, migration DSN): one transaction,
   `lock_timeout` 3s. It adds a table, a nullable column on
   `role_assignments` (metadata only, no rewrite), new functions, and new
   bodies for 123's role-assignment guards and audit, 123's custodial-act
   recorder (the six-parameter form becomes a wrapper) and 124's enrollment
   guard. Retry on a lock timeout.
2. **Deploy** `epigraph-operator` and `epigraph-tenancy-backfill` from the
   same commit. `verify` then checks the 130 definers' owner and grants. Older
   binaries keep working, except where `ELV10` applies.

**Rollback.** Roll back the `epigraph-operator` that passes `--act` first.
Then run `docs/runbooks/130-undo.sql` on the migration DSN, in one
transaction, BEFORE `129-undo.sql` and before `123-undo.sql` (130 adds
act-taking overloads of 123's definers). It archives every act as a
`platform.admin_act_archived` event, restores 123's and 124's bodies byte for
byte (every `ELV10` requirement goes with them), and drops the act table and
every 130 function. The `revoke_act_id` column, and the act ids that earlier
writes recorded, stay.

### Proposing and confirming admin acts (migration 131) — the act API, deploy order and rollback

The request path's half of migration 130: an elevated person PROPOSES an act
and CONFIRMS it with their passkey, and the maintenance CLI executes it.

- `POST /api/v1/admin/acts` `{kind, args, reason}` proposes the act as the
  caller.
  - Only an ELEVATED request may (a grant-mode elevated token); the database
    refuses any other with 403.
  - It is the ONE non-GET route an elevated token may write through. It
    writes only the act (an authority record the passkey must still
    confirm), through 130's elevation-gated definer, and the request is
    recorded in the elevated-access log like every elevated request.
  - The answer is the act id, its confirmation path and the URL on the
    relying party's origin. It answers 503 when no relying party is
    configured.
- `GET /api/v1/admin/acts?mine` returns the caller's OWN acts, newest first,
  with each step's outcome (migration 131's reader). Never anyone else's, and
  never the ceremony state or the evidence.
- `/elevate/act/<id>` (page), `/elevate/act/<id>/challenge` and
  `/elevate/act/<id>/assert` are the confirmation. They are anonymous by
  design, like the elevation page: the act id and the proposer's passkey are
  the credentials.
  - The page shows the STORED arguments, their digest, and the
    `epigraph-operator <verb> --act <id>` command that executes the act.
  - The WebAuthn challenge commits to the act: its id, its stored arguments
    digest, and a stored server nonce. A stored ceremony that does not is
    refused before any assertion is looked at.
  - Only the proposer's live passkeys confirm.
- MCP `propose_admin_act` (HTTP only) is listed and served only to an
  ELEVATED request. It answers only the confirmation URL under
  `EPIGRAPH_PUBLIC_BASE_URL`, and refuses when that is unset. A grant-mode
  elevation reaches it with the connector switch OFF.

Nothing is visible to an operator until the recorder gate opens (132): no
elevation is live before it, so nothing can be proposed. A confirmed act is
executed as the previous section describes.

1. **Migrate 131** (`epigraph-migrate`, migration DSN): one transaction,
   `lock_timeout` 3s, ONE new function (no table, no policy, no earlier
   body). Before the API that calls it.
2. **Deploy** `epigraph-api` (the routes) and the HTTP MCP units (the tool;
   set `EPIGRAPH_PUBLIC_BASE_URL` on them, as for `sudo`), and
   `epigraph-tenancy-backfill` from the same commit (`verify` checks the
   reader's owner and grant). Older binaries serve none of the routes or the
   tool.

**Rollback.** Roll back `epigraph-api` and the MCP units first (newest
first). Then run `docs/runbooks/131-undo.sql` on the migration DSN, BEFORE
`130-undo.sql`. The reader's `LANGUAGE sql` body records no dependency on
130's table, so 130-undo alone would leave it behind. The acts stay
(130-undo archives them).

### The offline confirmation verifier (no migration) — `epigraph-operator verify-confirmations`

The database cannot verify a WebAuthn signature. The definers that confirm
an elevation ticket (125) and an admin act (130) record what the API says it
verified, with the evidence. So a holder of the application DSN can forge a
confirmation through those definers, and a holder of the maintenance DSN can
write the rows directly. That cannot be prevented in this design; this verb
makes it DETECTABLE.

Run `epigraph-operator verify-confirmations [--since <RFC3339>] [--json]` on
the maintenance DSN, with `EPIGRAPH_WEBAUTHN_RP_ID` and
`EPIGRAPH_WEBAUTHN_ORIGIN` set to the values the API's ceremonies ran under.
It refuses to run without them (exit 1).
- For every CONFIRMED ticket and act, it re-verifies the stored evidence
  against the confirming passkey's stored public key, the rp id and the
  origin.
- It checks that the evidence's challenge is the row's own. An act's
  challenge is recomputed from the act id, its stored arguments digest and
  its stored nonce.
- It checks that the passkey is the person's, and that a device-bound
  passkey did not assert as backup-eligible.
- Across rows, it flags a challenge asserted more than once (a replayed
  evidence object), and an elevation session that no confirmed ticket opened
  (a session written directly).
- Refused assertions are counted, not verified.

- Exit 0: everything checked verifies. Exit 2: at least one finding. Each
  finding is printed and recorded ONCE as a `platform.confirmation_unverified`
  security event attributed to the person; a re-run reports it again and
  records nothing more. Exit 1: no relying party configured, or a failure.
- A wrong `EPIGRAPH_WEBAUTHN_ORIGIN` or `_RP_ID` makes every genuine
  confirmation fail (`assertion_does_not_verify`) and records a row for each.
  Check the two values against the API's before the first run.
- On a database without migration 130 the acts are skipped and the
  elevations are verified.

When to run it: before the FIRST real elevation (together with the check
that only the request units hold the application DSN, a precondition of
opening the recorder gate), after every admin session, and on a timer (step
10's `epigraph-verify-confirmations.timer.example`, hourly, with an alert). A
finding means a confirmation nobody's passkey made. End the person's
elevations (`end-elevation --person`), treat the application or maintenance
DSN as compromised, and rotate it.

Deploy: `epigraph-operator` from the same commit; nothing else. Rollback:
the previous binary (the recorded findings stay).

### Opening elevation (migration 132) — the preconditions, deploy order and rollback

Migration 132 is the ONE migration of the elevation stack that opens
migration 125's recorder gate (`epigraph_elevated_access_ready()`). Its body
is a readiness test: true while the per-access recorder (127's
`elevated_access` table and `epigraph_record_elevated_access`) is installed.
Every earlier migration of the stack ships the gate closed, so on a database
below 132 a confirmed ceremony opens a session that is never live.

From 132 on, a session is live only when ALL of these hold, re-checked on
every statement:
- the serving connection DECLARES the recorder. Only the recording builds
  do: the API `server` and the HTTP MCP units. A unit on an older build never
  elevates;
- the login is the application role, never a privileged login or a role
  switch;
- the person is a registered human holding a live assignment of an
  elevating role;
- the session's passkey is unrevoked, and its refresh family and human
  client are live;
- it has not expired (at most 15 minutes) and has not been ended.

**`epigraph-migrate` applies every embedded migration up to the build's head,
and so does `EPIGRAPH_MIGRATE_ON_BOOT`.** Deploying ANY build that embeds 132
opens the gate at its migrate step. A fresh install at the current head
therefore has the gate open from the start, and widens nothing until a
person holds both a passkey and an elevating assignment and completes a
ceremony. So the preconditions below come BEFORE the deploy that carries
132, or, on a fresh install, before the first passkey is enrolled:

1. `epigraph-operator verify-confirmations` (with the API's relying-party
   values) exits 0 on the target database.
2. Only the request units hold the application DSN. Check this on the host:
   the offline verifier detects a confirmation forged through that DSN, but
   it cannot stop one.
3. `epigraph-tenancy-backfill verify` passes, and the maintenance DSN is not
   the superuser. `verify` fails while a maintenance role, or PUBLIC, may
   CREATE in schema `public`, which is what would let a maintenance statement
   replace the gate.
4. Every request unit runs on the application role, with no role switch in
   its DSN (`options=-c role=...`) and no per-login default role.
5. Connector mode stays OFF: leave `EPIGRAPH_MCP_CONNECTOR_ELEVATION` unset
   until the connector's refresh-family scope has been measured and decided.
   The served path is the CLI / console elevate grant.

Applying 132 with no passkey enrolled and no elevating assignment held widens
nothing: a session needs both, and a ceremony.

1. **Migrate 132** (`epigraph-migrate`, migration DSN): one transaction,
   `lock_timeout` 3s, one function body. No table, policy or grant changes
   (`CREATE OR REPLACE` keeps the owner and the ACL).
2. **Deploy** nothing new for it: the recording builds are the ones the 127
   section already deployed.

**Rollback.** Run `docs/runbooks/132-undo.sql` on the migration DSN FIRST,
before every other elevation undo. It restores 125's `SELECT false`, so every
session stops being live at its next statement. No binary needs rolling back
first: a recording build on a gate-closed database serves every request
unelevated. Taking 127 back out also closes the gate by itself (the readiness
test reads the recorder), but run 132-undo first anyway.

### The elevation stack as a whole (migrations 124-132) — order, undo order, arming

The sections above hold the detail; this is the order across them. Record
each deployed commit as you go.

**Upgrading a database below 124.**

1. Migrate 124 (passkeys and enrollment tickets) and 125 (elevation tickets
   and sessions; inert, because the gate is closed).
2. Deploy the binaries that understand elevation: `epigraph-api`, the HTTP
   and fleet/stdio `epigraph-mcp` units, the maintenance CLIs
   (`epigraph-operator`, `epigraph-tenancy-backfill`), and `drain_jobs`.
   Older binaries stamp no elevation pair and never elevate.
3. Migrate 126 (the elevated read arms and write refusals) under its lock
   plan: timers stopped, no long transaction, outside backup windows.
4. Migrate 127 (the elevated-access log) and deploy the RECORDING builds (API
   server, HTTP MCP units). Then migrate 128 (the admin-scope switch, shipped
   UNARMED) and 129 (the standing admin arms follow the switch, under the
   lock plan), with the builds that read the switch.
5. Migrate 130 (pending admin acts) with the CLIs that take `--act`, then 131
   (a person reads their own acts) before the API and MCP builds that serve
   the act routes and tool.
6. Meet the preconditions in "Opening elevation (migration 132)", then deploy
   the build that carries 132. Its migrate step opens the gate.

**Then, on any database (fresh or upgraded):**

7. Enroll the operator's passkey (`epigraph-operator passkey-enroll`, then
   the ceremony on the operator's device at the relying party's host).
   Elevate once through the CLI path, read one row of another group, and
   confirm that its `elevated_access` row exists. Run `verify-confirmations`
   after every admin session and on a timer.

**Arming the admin-scope chokepoints** is a separate, later step. Do it only
after every request unit runs a build with the check chokepoint, and the
`oauth.admin_scope_would_strip` events have read zero for a soak window: run
`epigraph-operator arm-admin-scopes --reason TEXT --apply`. Once armed,
standing admin-only scopes count for nothing on an unelevated request, and no
grant mints them. Admin reads need an elevation, and admin writes are
maintenance-CLI acts. The rollback is `disarm-admin-scopes --reason TEXT
--apply`, with no DDL.

**Undo order.** Disarm first (if armed). Roll back the binaries, newest
first. Then run the undo scripts in reverse: `200-undo.sql` (if 200 is
applied; its reader and triggers read 124's and 130's tables), `132-undo.sql`, `131-undo.sql`,
`130-undo.sql`, `129-undo.sql` (after `169-undo.sql`, if 169 is applied),
`128-undo.sql`, `127-undo.sql` (which archives the log into
`security_events` first), `126-undo.sql`, `125-undo.sql`, `124-undo.sql`.
Each script's header names the binaries that must be rolled back before it.
`epigraph-operator revoke-passkey` is the break-glass that returns a passkey
holder to the bootstrap path without any undo.

## 11. Upgrade notes by migration

A fresh database applies every migration in one `epigraph-migrate` run, and
none of the orderings below arise. They matter when you **upgrade** a
database whose head is below the migration named. Find your database's head
(`SELECT max(version) FROM _sqlx_migrations WHERE success`), and read every
entry above it before you deploy.

The general rule, unless an entry says otherwise: migrate with
`epigraph-migrate` first, then deploy the binaries built from the same
commit. Where a migration's header gives a binding order, it is repeated
here. Each migration's header is authoritative and holds its full undo.

**If the head is below 480, stop every claim writer before the first
migration and keep them stopped until the last one has applied**
([why, and what to stop](#upgrading-from-below-480-stop-every-claim-writer)).

| Migration | When upgrading across it |
|---|---|
| 060 | A database provisioned outside the public migration series needs the reconcile runbooks first ([section 13](#databases-provisioned-outside-the-public-migration-series)). |
| 062–066 | 062 locks 25 tables in one transaction; 063–066 are `-- no-transaction` index builds ([section 4](#4-database-migrations)). After the tenancy backfill, `REINDEX INDEX CONCURRENTLY idx_claims_world_owned` ([section 6](#6-session-settings-and-connection-poolers)). |
| 074, 075, 076 | Binaries first, then a 24-hour zero-counter soak, then three separate migrate steps ([section 13](#upgrading-across-074075076-tenancy-required)). |
| 079 | The FORCE kill switch is `docs/runbooks/079-undo.sql`, run from the tree you roll back to ([section 5](#5-the-maintenance-dsn-and-the-maintenance-timers)). |
| 084 | Drops `public.ownership`. Run the backfill's transcription and `verify` with the release that still has them, then apply ([section 13](#retiring-the-ownership-table-084)). |
| 122 | [Operator binding (migration 122) — deploy order](#operator-binding-migration-122--deploy-order). |
| 123 | [The custodian role](#the-custodian-role-migration-123--deploy-order-and-rollback). Register every human first. |
| 124–132 | [The elevation stack](#the-elevation-stack-as-a-whole-migrations-124-132--order-undo-order-arming). Deploying any build that embeds 132 opens the elevation gate. |
| 140 | Migrate before (or with) the API ([section 8](#refresh-scope-migration-140--a-refresh-never-widens-a-chain)). Decide what to do with chains widened under 118. |
| 141 | Apply with or before the API and MCP binaries that read the access-token denylist. A current binary on a database without it refuses every authenticated request. Undo only after rolling the binaries back. |
| 144 | Install the `epigraph-cli reembed` that filters `is_current` BEFORE applying. An older reembed run after 144 raises `23514` on the first retired row and aborts. No reembed run may be in flight while it applies. |
| 148 | Register the workflow-ingest system agent before arming and before rotating its key, once every API and MCP binary is at or above 148 (the operator binding section, step 8). |
| 149 | The author-binding allowlist. No behaviour changes while the registry is empty. Undo: `docs/runbooks/149-undo.sql`, after rolling back the operator CLI and the MCP binaries built against it. Every allowlisted client's agent becomes unbound. |
| 150 | Drops `uq_claims_content_hash_agent` (`IF EXISTS`; a no-op where it is already absent). `ACCESS EXCLUSIVE` on `claims` for an instant under `lock_timeout = '3s'`: on a timeout, re-run in a quiet window. Undo only on a database with no duplicate `(content_hash, agent_id)` rows; `scripts/audit_claims_content_hash_agent.py` counts them, read-only. |
| 153 | [A lineage stays in its owner group](#a-lineage-stays-in-its-owner-group-migration-153--deploy-order-and-rollback): census before arming. |
| 154 | Seeds and verifies the canonical `claim_validity` frame. It refuses if a frame with another id holds the name. Its header gives the undo, which applies only where this file inserted the row and nothing references it yet. |
| 158 | Grants the maintenance role DELETE on `frames`, so `delete-frames` runs on a NOSUPERUSER maintenance login. Undo: `REVOKE DELETE ON public.frames FROM epigraph_maintenance;`. |
| 159 | A never-populated community group is bootstrapped by a maintenance session only. No rows change. Undo: re-run 106's `CREATE OR REPLACE FUNCTION public.epigraph_community_add_member`, which re-opens the bootstrap to every actor. A later re-statement of that function must start from 159's body. |
| 161–163 | Agent identity registration and the attestor role ([section 9](#agent-identities-and-the-attestor-login-migrations-161-162-163-166-179-180)). Without CREATEROLE, create and grant the attestor by hand. |
| 164, 165 | Keyless team groups and role-derived membership. Maintenance verbs only; undos in the headers ([section 9](#keyless-team-groups-and-role-derived-membership-migrations-164-165)). |
| 166 | Role-attached agents. Register identities before attaching them. Give an attestor created after 166 its EXECUTE on `epigraph_role_agent_may_run(uuid)` by hand. Undo after rolling back `epigraph-mcp` (`docs/runbooks/166-undo.sql`, after `180-undo.sql`). |
| 168 | An outsider's challenge is owned by the outsider. Apply BEFORE a binary built with it serves: that binary admits an outsider in its preflight, and without the attach rule the INSERT is refused (MCP "refused after the writer check", HTTP 403). An older binary on a migrated database keeps working. Short `challenges` locks under `lock_timeout`. Undo: in its header, after deciding what to do with any outsider-owned row. |
| 169 | Applied-cascade audit rows are read by instance admins only. Policy DDL on `security_events`: one transaction, 3 s `lock_timeout`, rerunnable. Older binaries keep working. Undo: `docs/runbooks/169-undo.sql`, BEFORE `129-undo.sql`. |
| 170 | A challenge's resolution columns change only through `epigraph_resolve_challenge`. Independent of the binaries. Undo: drop the four triggers and the guard function (its header). |
| 171 | **Binaries FIRST** (the API, `epigraph-mcp-full`, and `drain_jobs`, which runs the hosted jobs), then this migration. A binary built before it names `ON CONFLICT (content_hash, claim_id)` and fails `42P10` once the key is gone. No seal or unseal may be in flight while it applies. From the binary deploy on, a same-owner, byte-identical evidence write on a claim that already holds that body is refused as a duplicate (HTTP 400; the MCP evidence-writing tools return an error and roll the whole submission back). Undo only on a database with no duplicate `(content_hash, claim_id)` rows; the count query is in its header. |
| 172 | The refresh-rotation definer resolves its built-ins in `pg_catalog`. Undo: re-run 140's `CREATE OR REPLACE FUNCTION public.epigraph_refresh_token_rotate` block. |
| 173 | `harvester_sources` and `harvester_audit_reports` come under tenancy and FORCE. Apply before, or with, the API binary that lists both tables in `FORCE_PROTECTED_SET`: that binary refuses to serve where they exist un-FORCEd. An older binary on a migrated database is unaffected. Undo in its header, including removing both names from `079-undo.sql`. |
| 174 | Migrate BEFORE the API ([section 8](#refresh-grant-hardening-migration-174--confidential-clients-authenticate-on-refresh-a-chain-is-bound-to-its-connector-app)). |
| 175 | **Binding order; getting it wrong damages data silently** ([below](#migration-175-one-spelling-for-the-case-folded-edge-relationships)). |
| 176 | Caller-reachable refusals carry a refusal code (`AGK01`, `AAR01`–`AAR12`, `TEN01`–`TEN02`, `GRM01`–`GRM06`, `PRV01`). Each function is re-stated with only its `RAISE` text changed and the SQLSTATE kept, so callers that branch on the SQLSTATE behave the same. |
| 179 | Group-role bindings that admit only attached agents. A precondition refuses (`55000`, nothing changed) unless the three 165 bodies it re-states are 165's, by md5 of `prosrc`. Undo: end every `attached_agents` binding first; the statements are in its header. |
| 180 | Legacy fleet parents for registration. A precondition checks 166's registration body by md5 (`55000` otherwise). Undo: `docs/runbooks/180-undo.sql`, before `166-undo.sql`. |
| 181 | A group admin marks the group's re-key obligation through a narrow definer, which member removal calls. Undo: drop the function, and revert the repository to its direct `UPDATE groups`. |
| 183 | `workflows` rows carry tenancy (`owner_group_id`, `visibility`, NOT NULL, no default), backfilled from each plan's declared tenancy, with row security ENABLEd and FORCEd. A writer must name both columns (`workflows_require_tenancy`). Re-tenanting a workflow row is a maintenance act. |
| 184 | Retract one BBA without deleting it. One transaction holding ACCESS EXCLUSIVE on `mass_functions` from the first `ALTER TABLE` to the commit, including one sequential scan to add the CHECK. Measure the row count before the window. Apply BEFORE a binary with the matching readers serves (it selects `retracted_at`). An older binary keeps working. Undo only while no row is retracted (its header). |
| 185 | Once armed, a supersession is bound on its actor. A precondition refuses (`55000`) unless the function body is 153's (md5 `292b24b3dfb6b342f6f60d7868666236`). No order against the binaries. Undo: `185-undo.sql` before `153-undo.sql`. |
| 186 | The maintenance role may DELETE from `recall_events` and `events`, for `prune_recall_events`. No ordering. Undo: `REVOKE DELETE ON public.recall_events, public.events FROM epigraph_maintenance;`. |
| 188 | Client approval becomes a maintenance act. Apply with or after the binary built with it: an older binary on 188 answers the approve route with 500 (`42501`), and the newer binary answers 501 either way. Undo: re-grant EXECUTE on `epigraph_oauth_client_approve(uuid, text[], uuid)` to `epigraph_app`. |
| 189 | `events` is append-only for the application role (UPDATE, DELETE and TRUNCATE revoked). After 186; no order against the binaries. Undo in its header. |
| 190 | Every `SECURITY DEFINER` lists `pg_temp` last on its `search_path`. A precondition (`55000`) checks six function bodies by md5, and a postcondition refuses if any definer still lacks the trailing `pg_temp`. The undo, a re-run of six bodies and a path reset on 23 definers, is in its header. |
| 191 | The `retire-link` verb, and an audit row for every flip of `operator_links.retired`. Retired links stay retired after an undo. |
| 193 | Apply BEFORE a binary whose `cache_owner_frame_for_claim` calls `epigraph_claim_is_compound` serves; without it every owner lookup errors (`42883`). An older binary ignores it. Undo only after rolling the binary back. |
| 194 | **Binding order.** Migrate 194 only after every binary that can delete `mass_functions` rows on a privileged connection runs the release that keeps retracted rows on those paths. A binary still on an older build deletes a retracted row, the guard refuses it, and the whole administrative cascade aborts and is replayed for ever. Install a `delete-frames` built for 194 after the migrate. A precondition refuses (`55000`) unless `epigraph_cascade_delete_edge_bbas(uuid[], text)` has 117's body (md5 `39f3eacd53e7717a323759ec91b5c2c0`) and its `proconfig` is `search_path=pg_catalog, public` or `search_path=pg_catalog, public, pg_temp`. Check first with `SELECT md5(prosrc), proconfig FROM pg_proc WHERE oid = to_regprocedure('public.epigraph_cascade_delete_edge_bbas(uuid[], text)')`. Undo: `docs/runbooks/194-undo.sql`. |
| 220 | `jobs.redelivery_count`, which bounds the crash re-delivery of a one-attempt job. **Migrate BEFORE** rolling out a `drain_jobs` built with the bounded reaper: its reaper names the column, and on a database below 220 every run fails at its first statement (`42703`) and drains nothing. An older `drain_jobs` ignores the column. Undo: `docs/runbooks/220-undo.sql`, only after rolling every such `drain_jobs` back. |
| 231 | `epigraph_app` becomes NOLOGIN. **Binding order: move every service off an `epigraph_app` DSN first.** Create a login of its own for each one (section 2, step 4), point its DSN at it, restart it, and check `SELECT usename, count(*) FROM pg_stat_activity WHERE usename = 'epigraph_app' GROUP BY 1` returns no row. 231 refuses (`55000`, nothing changed, nothing recorded) while any session is logged in as `epigraph_app`, so migrating with the API still on the old DSN stops the deploy instead of the API; re-run `epigraph-migrate` once it has moved. It sees only OPEN sessions: a unit that is stopped during the migration, or a timer that connects now and then, passes it and is refused at its next connect (`role "epigraph_app" is not permitted to log in`), so find every DSN naming `epigraph_app` before migrating. A migration login that is neither a superuser nor holds CREATEROLE with ADMIN on the role fails it (`42501`) while the role can log in; run `ALTER ROLE epigraph_app NOLOGIN;` as a superuser and re-run. A cluster where the role is already NOLOGIN (every fresh install) is unchanged. Undo: `ALTER ROLE epigraph_app LOGIN;` as a superuser (the password is kept). |
| 236 | `epigraph_live_memberships(agent)` answers only for the session principal. **Binaries FIRST** (the API, `epigraph-mcp-full`, `drain_jobs`, and every other service that links `epigraph-db` and resolves viewers: bump its pin to a revision with this change), then this migration. A binary built before it calls the read on an unstamped pool and gets no rows: every viewer resolves to public-only and every delegated run token is refused. The new binaries work against 235's body too. **`EPIGRAPH_MIGRATE_ON_BOOT` applies every embedded migration, as `epigraph-migrate` does:** do not run a 236-embedding build with it set until every other viewer-resolving binary is upgraded, or the first restarted server applies 236 under the old ones. Unset it on every unit for this rollout and apply 236 with `epigraph-migrate` last (or ship the binary change in a release before the one that embeds 236). Undo: `docs/runbooks/236-undo.sql`, BEFORE rolling back to a binary that predates 236. |
| 240 | `behavioral_executions` (a workflow's recorded runs) carries its workflow's tenancy (`owner_group_id`, `visibility`, stamped from the `workflows` row, else the flat workflow claim) under FORCEd row security, and its runs follow the workflow when the workflow row or claim is re-tenanted. Apply as the maintenance role or a superuser (`BEX01` otherwise, when the table holds rows). **Measure first:** runs whose `workflow_id` names neither a `workflows` row nor a claim make it refuse (`BEX01`, `23503`, nothing changed); the query is in the migration header. **Migrate before, or with,** the binary built with it: that binary lists the table in `FORCE_PROTECTED_SET`, records the flat `report_workflow_outcome` run and `POST /api/v1/workflows/:id/behavioral-executions` on the caller's stamp, and its operator CLIs account for the re-stamped runs; an older API or MCP binary on a migrated database has a group workflow's flat run refused (MCP: logged, HTTP: 500), and an older operator CLI rolls back a batch that re-tenants a workflow with recorded runs. Undo: `docs/runbooks/240-undo.sql` after rolling the binary back. |
| 248 | The attach verb refuses an unregistered identity (`ROL03`), and an application session asks `epigraph_role_agent_may_run` only about its own stamped principal. A precondition checks both 166 bodies by md5 (`55000` otherwise). Deploy `epigraph-mcp-full` built with it together with, or before, the migration, for EVERY copy that connects on an application login, including the binary the host mounts into its agent containers: an older binary asks unstamped, is refused `42501`, and refuses to boot. The host asks on its attestor login, which 248 exempts by role membership only; check first that `SELECT pg_has_role('<host attestor login>', 'epigraph_identity_attestor', 'MEMBER')` is true (a direct EXECUTE grant is not enough). Check the precondition with `SELECT md5(prosrc) FROM pg_proc WHERE oid IN (to_regprocedure('public.epigraph_attach_agent_to_role(text, uuid, timestamptz, timestamptz, text)'), to_regprocedure('public.epigraph_role_agent_may_run(uuid)'))` (166's: `434b06ab5e01ac9d13953ed1c4a4b647` and `eac9e167f74f426e664fd2c5e7f1f428`). Undo: `docs/runbooks/248-undo.sql`. **Rolling `epigraph-mcp-full` back to a pre-248 build needs the undo first.** |
| 251 | The retracted-BBA grant ledger and its NOLOGIN owner `epigraph_bba_guard_owner`. **Needs a SUPERUSER migration login** (it creates the role and re-owns three functions to it; otherwise `42501`, nothing changed, nothing recorded). **Install the `delete-frames` built with 251 with it**: an older one counts the purge's grant writes the 194 way and refuses its purge (rolled back, nothing written). The API and MCP binaries need no change. It refuses (`55000`) unless the five bodies it re-states are those at 250 (predeploy: `SELECT p.oid::regprocedure, md5(p.prosrc), p.proconfig FROM pg_proc p WHERE p.proname IN ('epigraph_mass_function_retract_guard', 'mass_functions_retracted_delete_guard', 'epigraph_mf_purge_granted', 'epigraph_purge_mass_functions', 'epigraph_unretract_mass_function')` returns `be48455cec9bc897f0f13473129c52ff`, `baf4285cd182aed1493a90a5eefef454`, `2ac6c54699fcbb785e624a377997247b`, `85e75b8d2da5a4a1a97496c7303d0c83`, `3f0369e03257d9be2c1d62644c334c60` with the paths in its header; the retract guard's `proconfig` may be `{search_path=pg_catalog, public}` or, after backlog eff4aaf5's interim `ALTER FUNCTION epigraph_mass_function_retract_guard() SET search_path = pg_catalog, public, pg_temp`, `{"search_path=pg_catalog, public, pg_temp"}`), and unless the owner is isolated at the end: no non-superuser role may be a member of `epigraph_bba_guard_owner` or hold ADMIN OPTION on it, no non-superuser may be CREATEROLE, and no role but the owner (and members of the table owner) may write `mass_function_purge_grants` (never grant `pg_write_all_data` to a login). Check before: `SELECT rolname FROM pg_roles WHERE rolcreaterole AND NOT rolsuper` returns no row. After it, a script that wrote `mass_function_purge_grants` or cleared the retract columns directly on the maintenance DSN is refused; purge through `epigraph-operator delete-frames` / `epigraph_purge_mass_functions` and un-retract through the route or tool. Undo: `docs/runbooks/251-undo.sql` (export the ledger first; leaves the role; puts the retract guard back on `pg_catalog, public, pg_temp`, not 184's path). |
| 254 | Apply BEFORE a binary whose `EdgeRepository::reaches_in_force_conn` calls `epigraph_edges_reach` serves; without it every `link_hierarchical` call that writes an `invokes`, `executes` or `depends_on` edge errors (`42883`) and writes nothing. An older binary ignores it. 254 refuses new cycles only; it does not repair a cycle already in the graph. Undo: `docs/runbooks/254-undo.sql`, only after rolling the binary back. |
| 255 | `epigraph_app` can no longer INSERT or UPDATE `papers.licence`, nor UPDATE `papers.doi` or `papers.id` (which would move an open-licensed row onto another DOI); it keeps INSERT on every other column and UPDATE on `title` and `journal`. Set a licence on the maintenance DSN with `SELECT epigraph_set_paper_licence('<paper id>', '<SPDX id>', '<where the licence was read>');` (NULL clears it; one `paper.licence_set` audit row per call). A hand-written client that names `licence` in an INSERT, or anything but `title` and `journal` in an UPDATE, on the request DSN now fails `42501`. Before migrating, review every non-NULL `papers.licence`: those set before 255 have no audit row. Undo: `docs/runbooks/255-undo.sql`. |
| 257 | The retire verb becomes the only non-superuser way to retire an operator link (a direct `UPDATE ... SET retired` by a maintenance login is refused `42501`), and the audit row records each revoked membership's id and role. **Apply as a superuser**, on a cluster with **no non-superuser CREATEROLE role**: check `SELECT rolsuper FROM pg_roles WHERE rolname = current_user` on the migration DSN is true and `SELECT rolname FROM pg_roles WHERE rolcreaterole AND NOT rolsuper` returns no row. With such a role present 257 refuses (`55000`, nothing changed) and `epigraph-migrate` fails; remove the attribute and re-run. A non-superuser migration login takes the NOTICE path: 191's grants stay, a maintenance login can still retire directly, and `epigraph-tenancy-backfill verify` FAILs (`DEDICATED_OWNER_DEFINERS`). A cluster with no superuser at all (a managed service whose admin login is CREATEROLE) is an **unsupported configuration** for this control: a hand-provisioned role fails `verify`'s isolation check because that admin login is CREATEROLE. Undo: `docs/runbooks/257-undo.sql`. |
| 261 | `jobs.run_after`, the not-before time the drain writes on a retryable failure so a job waits out its handler's backoff. **Migrate BEFORE** rolling out a `drain_jobs` built with it: its claim names the column, and on a database below 261 every run fails at its first claim (`42703`) and drains nothing. An older `drain_jobs` ignores the column. Undo: `docs/runbooks/261-undo.sql`, only after rolling every such `drain_jobs` back. |
| 271 | Every function that pins a `search_path` lists `pg_temp` last, and every trigger function pins one (`ALTER ROUTINE .. SET search_path` only; no body changes). No ordering against the binaries. The sweep refuses (`55000`, nothing changed) a function whose path lists `pg_temp` (in any letter case) before another schema, or whose path it would rebuild has an item that is not a plain lower-case name or `"$user"`; check first with `docs/runbooks/271-precheck.sql` (read-only; expect no row). Apply it AFTER every lower-numbered migration still pending: one applied later is not swept by it (the ratchet's production-order test catches one that merges after 271 with a bad path). If an out-of-band `ALTER FUNCTION .. SET search_path = .., pg_temp` was applied before 271, 271 skips those functions, and the undo reverts them too (see its header). Undo: `docs/runbooks/271-undo.sql`. |
| 347 | `harvester_enriched_concepts` comes under tenancy and FORCE (existing rows become `('public', world)`, what every reader saw). Apply before, or with, the API binary that lists it in `FORCE_PROTECTED_SET`: that binary refuses to serve where the table exists and is not FORCEd. An older binary is unaffected. Undo: `docs/runbooks/347-undo.sql` (refuses while a concept is group-private). |
| 348 | `/oauth/register` gives a self-registered agent no owner; the owner is named at approval. **Migrate BEFORE** the API binary of this change (it writes `owner_id = NULL` for an agent, which 001's CHECK refuses: every agent registration a 500); an older API runs on 348 unchanged. The `approve-client` verb of this change calls 348's four-argument approval (`42883` below 348). 348 clears the owner `/oauth/register` guessed for every PENDING self-registered agent (`agent_id` NULL), one `oauth.client_owner_cleared` security event per row with the previous owner. Any other tool that approves clients with a hand-written three-argument `epigraph_oauth_client_approve` keeps working for non-agent clients; on an agent it fails for an ownerless one (`23514`) and keeps the existing owner of any other without naming it, so approve agents with the four-argument form and the owner named. An agent ALREADY ACTIVE with a guessed owner keeps it: count active agent clients whose `agent_id` is NULL or links a `derived` agent and whose owner is the oldest active human client, and decide each one's owner. Undo: `docs/runbooks/348-undo.sql` (refuses while an agent client has no owner, including the rows 348 cleared). |
| 350 | `epigraph_identity_attestor_faults()` also names any non-superuser member of the attestor in any form (an ADMIN-only grant included), any non-superuser holder of ADMIN OPTION on it, and any non-superuser CREATEROLE role (section 9). No order against the binaries. **Measure first:** where the attestor role exists, 350 refuses (`55000`, nothing changed) while any such role exists; the query is in the migration header, and any row it returns must be revoked (an ADMIN grant an older non-superuser migration runner still holds is a real fault) before migrating. **Precondition** (`55000`, nothing changed): the function must still be 161's body (`md5(prosrc)` `31cac2063a345bfff500e75b4095c4fa`) on 271's path `pg_catalog, public, pg_temp`; a database where it was re-stated otherwise needs a reconciling migration instead. `epigraph-tenancy-backfill verify` of this release runs the function and fails once per fault, before 350 is applied too (it then reports 161's narrower set). Undo: `docs/runbooks/350-undo.sql` (restores 161's body on 271's path). |
| 354 | The five harvester tables (`harvester_sources`, `harvester_fragments`, `harvester_audit_reports`, `harvester_claim_provenance`, `harvester_enriched_concepts`) are dropped with their grants, triggers and policies, and the four shared definers that named them are re-stated without those arms. **Measure first:** `SELECT count(*)` of each as a superuser; 354 refuses (`55000`, nothing changed) while any holds a row. **Migrate FIRST, then the API binary of this change**: that binary's seal no longer blanks harvester fragment text, so it must not serve a database below 354 that holds harvester rows. An older binary boots on 354 but its seal fails (`42P01`). The operator CLI of this change refuses a database below 354. Apply as a superuser. Undo: `docs/runbooks/354-undo.sql` (recreates the tables empty, owned by the login that runs it, with a fresh migrate's grants; run it before any older runbook that names them). **Before 354, record each table's owner and ACL** (`\dp public.harvester_*`) so an undo can be compared against it. |
| 355 | Declares `papers.abstract_text` (`text`, nullable) and `papers.properties` (`jsonb NOT NULL DEFAULT '{}'`), with `epigraph_app` INSERT (not UPDATE) on both, as a deployed database already carries them. No order against the binaries. Where both columns already exist it runs no ALTER TABLE; where their INSERT grants exist too (255 ran after the columns appeared) it changes nothing, and where they do not it adds `epigraph_app` INSERT on them. A column that already exists with a different definition is left as it is, without a warning; only the end-state comparison below shows it. **After migrating**, the end-state catalog comparison should show no `papers` column or column-ACL difference from a fresh migrate. No undo: reversing it would mean dropping the columns, which destroys their data on a deployed database. |
| 359 | The three `*_require_tenancy` trigger bodies' caller-reachable refusals carry a refusal code (`TEN03`–`TEN06`): 216's bodies re-stated with only the RAISE text changed (and row ids moved from the message to DETAIL) and every SQLSTATE kept. No order against the binaries: an older binary answers them as before; this change's binary answers each 400 with its code (a coded `23503` is an input refusal, an uncoded one keeps the foreign-key answer). **Precondition** (`55000`, nothing changed): each body must still be 216's (`md5(prosrc)` `f7b1d866f389d2ab9d92c214c3bdd91c` claims, `e2bfce6d72f7ddc4fdbe887239b0e130` derived, `892f65582789246ab3aeaf29213957a2` root); **measure first** that the deployed database's three bodies carry those md5s, and a database where one was re-stated otherwise needs a reconciling migration instead. Undo: `docs/runbooks/359-undo.sql` (re-states 216's bodies; refuses over a body a later migration re-stated). |
| 410 | **Binding order.** Install the `delete-frames` built with 410 together with it: an older binary's `DELETE FROM frames` is refused 42501 over 410 and a 410 binary finds no definer before it (both roll back, nothing written). Moves DELETE on `frames` from the maintenance role to `epigraph_frame_purger`, the NOLOGIN owner of `epigraph_custodial_delete_frames`, which deletes only for a live `role:platform-custodian` and writes a `platform.frames_deleted` row. Needs a superuser migration login and the maintenance role (it refuses otherwise, nothing changed). `epigraph-tenancy-backfill verify` re-checks the owner, the revoke, the role's attributes, memberships and isolation, and reports a missing definer while 410 is recorded applied. Undo: `docs/runbooks/410-undo.sql`. |
| 426 | `experiments` and `experiment_results` carry their hypothesis claim's tenancy (`owner_group_id`, `visibility`; a result takes its experiment's) under FORCEd row security, and follow the claim when it is re-tenanted; `epigraph_node_tenancy` meets an experiment or result edge endpoint with its own row, and a one-time re-meet narrows the existing edges onto group-private ones. Apply as the maintenance role or a superuser (`EXP01` otherwise, when either table holds rows). **Measure first:** the live schema of both tables (023 was applied out of band) and the rows whose parent is missing, which make it refuse (`EXP02`, nothing changed); `epigraph_node_tenancy` must still have 405's body (`55000` otherwise). **Migrate before, or with,** the binary built with it: that binary lists both tables in `FORCE_PROTECTED_SET` and requires 426's triggers at boot once 426's functions exist, and its operator CLIs account for the re-stamped experiments; an older operator CLI rolls back a batch that re-tenants a hypothesis with experiments. Undo: `docs/runbooks/426-undo.sql` after rolling the binary back and after 470's undo, and before 405's. |
| 439 | The MCP server's `claims:admin` borrow is recorded by a definer and the recorded borrow credits the calling admin across humans; a deferred cascade of a recorded borrow names the calling admin; 185's inherited-successor relief is removed. **Order:** see [Releasing 439 and 440](#releasing-439-and-440): one migrator run applies both when the build holds both. The ownership P3 binary first; measure that no non-author wrote an inherited-shape successor in the last 30 days; migrate; an OPERATOR registers the HTTP MCP server's own agent (`epigraph-operator register-system-agent --role mcp-server --agent <id> --key-not-legacy-ok --reason TEXT --apply`, maintenance DSN); then deploy the binary that records the borrow (until the registration every borrow is refused `ABR02`, nothing written). A precondition refuses (`55000`) unless the trigger body is 389's (md5 `9c575e0cd939487c9d866b234c962868`), the deferral definer is 398's (md5 `7199c3168a4bcd884ac9edaeecb3fc82`) and the role CHECK is 208's. Undo: `439-undo.sql` before `398-undo.sql` and `389-undo.sql`. |
| 440 | The caller of a `claims:admin` borrow is read only from 439's record: the claims trigger (439's body), `claims.retired_by` (398's guard) and the supersession act edge (432's guard) stop reading the self-settable setting 389 introduced, and read the maintenance-owned `epigraph_admin_borrow_caller(uuid)`. **Order:** no HTTP MCP server that does not RECORD its borrows may serve on 440, so either release 439 on its own first or stop the MCP server across the migration: [Releasing 439 and 440](#releasing-439-and-440). After migrating, check that the reader is owned by `epigraph_maintenance` (`epigraph-tenancy-backfill verify`; under another owner a borrowed retraction or dedup silently records the server agent as the retirer). Every retirement by a binary built with 440 fails (`42883`, nothing written) until 440 is applied. A precondition refuses (`55000`) unless the three bodies are 439's (md5 `fd2cf2d66fc80c82bad7c9e881c67c65`), 398's (md5 `649d78efd1aab31af59f2369e75f753a`) and 432's (md5 `411aa3196f72ea6ba991de0db94ea8c2`). Undo: in the order [Releasing 439 and 440](#releasing-439-and-440) gives under "Rolling back", `440-undo.sql` before `439-undo.sql`, `432-undo.sql`, `398-undo.sql` and `389-undo.sql`. |
| 442 | `experiment_entities` becomes maintenance-only: FORCEd row security with one bypass-only policy, so an application session reads no row. No row or grant changes. **Migrate before, or with,** the API binary that lists the table in `FORCE_PROTECTED_SET`: that binary refuses to serve where the table is not FORCEd. An older binary is unaffected. `ACCESS EXCLUSIVE` on this table for an instant under `lock_timeout = '3s'`; re-run on a timeout. **Measure first:** that nothing outside this repository reads the table on the application login. Undo: `docs/runbooks/442-undo.sql` after rolling the binary back. |
| 449 | `evidence_embeddings`, one vector per (evidence row, embedding space), and the first image space `jina-v4-1024`. `embedding_spaces` gains `holds` (`'claims'` or `'evidence'`): what a space's vectors are computed from. **Migrate before the binary** built with it: that binary's privatization seal deletes from the table and fails without it (42P01; the seal rolls back). An older binary runs over 449 unchanged while the table is empty; once it holds a row, an older binary's seal of that evidence is refused at COMMIT (42501). **Rebuild and install `epigraph-operator` with it:** an older one does not count the vectors that follow their evidence, so its restrict, regroup and re-own batches and their reversals roll back once evidence they move has a vector. If the API starts before 449 has run, it serves and logs a warning naming `evidence_embeddings`; `epigraph-mcp` has no such check. Locks until COMMIT: SHARE ROW EXCLUSIVE on `evidence`, `evidence_encryption` and `groups` (their writes wait, reads do not), ACCESS EXCLUSIVE on `embedding_spaces` (its reads wait too); `lock_timeout` is 3s, so re-run it if it times out. The undo takes ACCESS EXCLUSIVE on all four, so reads wait too. **Measure first:** `embedding_spaces` exists (420 applied) and holds no `jina-v4-1024` row. Undo: `docs/runbooks/449-undo.sql`, before 420's. |
| 450 | An edge event is listed only to a reader of its edge, and an edge's private declaration is always recorded and is not widened by its endpoint or by a plain UPDATE (284's `unmet` rule is unchanged); a declared owner must be a group the writer can write. **It can deadlock with live claim writes: [stop every claim writer](#upgrading-from-below-480-stop-every-claim-writer) first.** **Binding order: migrate first.** A 450 binary's event list, graph snapshot and webhook fan-out call `epigraph_edge_tenancy_by_ids(uuid[])` and fail (`42883`: a 500, no page; a suppressed delivery) without it; an older binary runs unchanged over 450. **Precondition** (`55000`, nothing changed): `epigraph_edges_record_declaration()` is still 260's body (`md5(prosrc)` `8310ef58797fcf7412743ba9aa61fb0b`) and `epigraph_edge_declared_meet` 284's (`896adc06993258dc5ced92c77bf46196`). **Measure first** those two md5s, and the time of the newest-50 event list for an ordinary viewer before and after: it runs one more definer call per event examined. No row is changed. Creating the triggers and the policy takes a brief exclusive lock on `edges` and gives up after 3 s (retry at a quiet moment). Undo: `docs/runbooks/450-undo.sql`, after the binary is rolled back and before 284's or 260's undo. |
| 452 | `readable_set_epochs` replaces `atlas_layout_epoch` and `atlas_map_epochs`, which it drops. **It can deadlock with live claim writes: [stop every claim writer](#upgrading-from-below-480-stop-every-claim-writer) first.** **From this migration until the API is restarted on the new binary, an older API answers 500 on `GET /api/v1/atlas/maps` and `GET /api/v1/graph/links`.** The deploy order and the other routes affected are in the 452 entry of `migrations/README.md`. Undo: `docs/runbooks/452-undo.sql`. |
| 455 | `share_claims_with_team` and `publicize_claims` ask for a registered person, hold a claim with sealed rows, a rejected proposal or (share) a home-group reader who does not read the team, and `narrow_claims` lets that person take their own act back. **Before**, register everyone who shares, publishes or takes an act back (`epigraph-operator register-human-operator`): anyone else is refused afterwards. A precondition refuses (`55000`, nothing changed) unless share is 430's body, publicize 413's and narrow 396's, by md5 of `prosrc`. No order against the binaries; that an undo needs the person's own token, not an agent client's naming them, holds once the binary built with it serves. Undo: `docs/runbooks/455-undo.sql`, before `430-undo.sql`. |
| 456 | A share takes the claims' saved revisions along: `epigraph_share_claims_with_team` gains a four-argument form, and the three-argument one becomes a wrapper that takes none. **Apply before the binary built with it,** which calls the four-argument form and answers `share_claims_with_team` with an error without it; an older binary keeps working on the wrapper. That binary previews a share or a publicize unless the call says `dry_run: false`, so tell every caller first. A precondition refuses (`55000`, nothing changed) unless the share is 455's body, by md5 of `prosrc`. Undo: `docs/runbooks/456-undo.sql` after rolling the binary back, and before `455-undo.sql`. |
| 470 | A declared edge whose endpoints' own groups leave no room for its declared groups is held (readable by maintenance only) until they do, instead of taking its endpoints' groups; re-pointing an edge into that state is refused (`TEN09`, 23514), and so is an UPDATE that narrows a declared edge to a group that is neither declared nor an endpoint's without setting `declared_co_owner_group_id` in the same statement (`TEN10`, 23514). **No order against the binaries**; after 450. A binary built before it answers `TEN09` and `TEN10` with a generic error instead of the message, and its reversals (un-mark, `reown-reverse`) write a recorded tuple as it is, so one can be refused with `TEN10`: run them with a binary of this release. **Precondition** (`55000`, nothing changed): `epigraph_edges_declared_guard()` is still 450's body (`md5(prosrc)` `2d0e2952661e087ab42eea7654ebcdfe`) and `epigraph_edge_declared_meet` 284's (`896adc06993258dc5ced92c77bf46196`). **Measure first** those two md5s and the declared edges already on their endpoints' groups (the query in the migration's LIMITS): each is settled only at its next tenancy write. **Measure also** the declared edges whose tuple names a group nothing records (the second query there, read-only; expected 0): such a narrowing is lost at the next change of an endpoint, and until then an un-mark or a `reown-reverse` of that edge refuses. So settle each row in a maintenance session before applying 470: declare the group (`UPDATE edges SET declared_co_owner_group_id = <group>`), or clear it from the tuple. No row is changed. Creating the triggers takes a brief lock against writes on `edges` and the eleven endpoint tables and gives up after 3 s (retry at a quiet moment). Undo: `docs/runbooks/470-undo.sql`, after 472's where 472 is applied (it refuses, `55000`, while 472 stands), and before 450's, 426's and 405's (the last two refuse, `55000`, while 470 stands); an edge held then stays held. |
| 471 | A resolution of a challenge or a conflict is a claim (`claim_resolutions`, its definers, triggers on `claims`, `challenges` and `claim_encryption`). Apply BEFORE a binary built with it serves: that binary settles challenges, lists them, and answers `get_claim` through the new functions and table; without them the API still boots, and those paths error and write nothing. Install the `epigraph-operator` of the same build before the next restrict, regroup or re-own batch: it takes a claim's resolutions along, where an older one meets rows its census does not know and rolls the batch back. An older serving binary keeps working on the migrated database; it settles as before, writes no resolution claim, and is refused (`RSV04`) only on a challenge that a resolution claim already answers. Undo: `docs/runbooks/471-undo.sql`, binary first, export the table first. |
| 472 | `analyses` carries the tenancy of the claims it concludes on (`concluded_claim_ids`, `owner_group_id`, `visibility`) under FORCEd row security, and follows them when they are re-tenanted; an edge onto an analysis and a ledger row about one take the analysis's own pair. Apply as the maintenance role or a superuser (`ANL01` otherwise, when the table holds rows), in a write-quiet window: it holds ACCESS EXCLUSIVE on `analyses` and SHARE ROW EXCLUSIVE on `claims` through the backfill (`lock_timeout` 3s; re-run on a timeout). **Measure first:** `SELECT count(*) FROM analyses` and how many have neither a `concludes` nor a `provides_evidence` edge onto a claim (those become readable to their agent's personal group only); `epigraph_node_tenancy` must still have 426's body and `epigraph_provenance_record_tenancy` 421's (`55000` otherwise, nothing changed). **Migrate, then restart on the binary built with it without a pause:** that binary lists the table in `FORCE_PROTECTED_SET` and writes the new column; an older binary's `POST /api/v1/analyses` is refused, an analysis its experiment loop records stays readable to its writer's own group only, and an older operator CLI rolls back a batch over a claim with analyses. See [An analysis recorded between 472 and its binary](#an-analysis-recorded-between-472-and-its-binary). Undo: `docs/runbooks/472-undo.sql` after rolling the binary back, and before 470's, 426's and 421's undos. |
| 475 | A guard on which `agents` rows may be given to a group (`AGN01`, `AGN02`, 42501), their edges following in the same statement, and 406's and 368's edge followers re-stated over `epigraph_node_tenancy`. **No order against the binaries**; `epigraph-operator scope-authors` needs it. **Precondition** (`55000`, nothing changed): `md5(prosrc)` of `epigraph_paper_edges_follow()` is `6f2f9aa5b0997857eeeb1c38f9c357df` and of `epigraph_workflow_edges_follow()` `464606f1a5c70c667be59d108f0d5182`, and no INVALID or different index stands under one of its six index names (the error names it and the `DROP INDEX CONCURRENTLY` to run). No row is changed. **Build the indexes first** on a database with a large `claims`, `edges` or `mass_functions` table: run the six `CREATE INDEX` statements of the file's section 0 by hand as `CREATE INDEX CONCURRENTLY IF NOT EXISTS`, one at a time and outside a transaction, and check that each is valid (`SELECT indexrelid::regclass FROM pg_index WHERE NOT indisvalid`); the migration keeps them and takes no lock on those tables. Otherwise it builds them itself, and writes to those tables wait for the scans and until it commits; a transaction that writes two of them meanwhile can deadlock with it (`40P01`: one side is rolled back, the writer or the migration), so [stop every claim writer](#upgrading-from-below-480-stop-every-claim-writer) first. Creating the triggers takes a brief lock against writes on `agents` and gives up after 3 s (retry at a quiet moment). Undo: `docs/runbooks/475-undo.sql`, before 470's, 406's, 405's and 368's (which refuse, `55000`, while 475 stands). |
| 476 | Publicizing or sharing claims takes their author records along: widened in place, or merged into the target scope's record with the same recorded ORCID (`agent_merges`, `agent_kept_distinct`, `epigraph_widen_act_authors`, the redirect, the named merge and the revert). **Migrate before the binary**: its `get_agent` and `GET /api/v1/agents/:id` call `epigraph_agent_merged_into`, and answer an error without it. An older serving binary keeps working on the migrated database; its two acts already move the authors, and only their answer does not list them. **Needs 475** (its principal rule). **Measure first** (maintenance connection): public ORCIDs recorded on more than one public author record, expected 0, since a merge needs one survivor. **Precondition** (`55000`, nothing changed): `epigraph_widen_act_papers` still has 406's body (`md5(prosrc)` `b3d09bdaa2877f37bcd445eb1f7eb615`). Takes no table lock that blocks reads (`lock_timeout` 3s; re-run on a timeout). A merge is taken back with `epigraph_revert_agent_merge(merge id, reason)` (from 503 on the reason is a code), and two records are joined by a person with `epigraph-operator merge-authors`. Undo: `docs/runbooks/476-undo.sql`, binary first, then the undos of 503, 484 and 479, then this one, before the undos of 475 (which refuses while 476 stands), 472, 470, 456, 455, 406, 405 and 368. It refuses while 479 or 503 is in place, and while a merge is not reverted or a pair is marked as kept distinct. |
| 477 | A sealed claim's own group holds no new plaintext evidence on it: two triggers refuse such an evidence row (`EVS01`, 42501) and a move of a sealed claim to a group that holds a plaintext row on it (`EVS02`, 42501). Unseal, make the change, then seal again; no session is exempt. **No order against the binaries.** No row is read or changed. Creating the triggers waits for the writers in progress on `claims` and `evidence`, blocks new ones until it commits, and gives up after 3 s (retry at a quiet moment). Undo: `docs/runbooks/477-undo.sql`; it refuses (`55000`) while a later body of either function is in place. |
| 478 | Objects that a table older than migration 001 can lack: the column `edges.prov_type`, the CHECK `evidence_signature_requires_signer`, and an `epigraph_agent_principal_reason` that answers whatever columns `source_artifacts` has. **Apply BEFORE a binary that compares `edges.prov_type`** (a supersession and `epigraph-operator retire-repeated-edges` do; they fail with `42703` without it). An older binary does not read the column. **Precondition** (`55000`, nothing changed): the function holds 475's `source_artifacts` arm once. **Measure first:** `SELECT count(*) FROM evidence WHERE (signature IS NULL) <> (signer_id IS NULL)`, expected 0: a row it counts can no longer be updated (`23514`) until its signature and signer agree; and `SELECT has_table_privilege('epigraph_maintenance', 'public.source_artifacts', 'SELECT')`, expected true: the function runs as that role and otherwise fails with `42501`. Where the column or the CHECK is missing it takes ACCESS EXCLUSIVE on `evidence` and `edges` until it commits, for catalog changes only (no scan, no rewrite), and gives up after waiting 3 s for a lock (retry at a quiet moment); otherwise it locks no table. No row is changed. The CHECK is added NOT VALID; `ALTER TABLE evidence VALIDATE CONSTRAINT evidence_signature_requires_signer` may be run later by hand. Undo: `docs/runbooks/478-undo.sql`, after undoing 494 and any later migration that re-states the function. The undo leaves the column and refuses an unfamiliar function body. |
| 479 | A row attached to a claim by a member of its group (`evidence`, `mass_functions`, `reasoning_traces`, `challenges`, `claim_frames`), and a share of a claim, take the claim row lock a narrowing or a publicize takes, first and in id order. **Order:** deploy it with, or after, the binaries of #1495, in which re-assessment locks the claim first. The binary calls `epigraph_lock_claims_for_share` before a share where the function exists, so either may go first; until both are in place a share and another write to the same claims can stop each other, which ends in a retry. **Precondition** (`55000`, nothing changed): `md5(prosrc)` of `epigraph_attach_writer_owner()` is `9c3d9eea0cef6a2cf580ca30518064aa` and of the four-argument `epigraph_share_claims_with_team` `70eca50dbb3eea0accd0fc683c73fef7`. It needs 476 (same refusal without it). No row is changed. Creating the trigger takes a brief lock against writes on `claim_frames` and gives up after 3 s (retry at a quiet moment). Afterwards an attach waits for a transaction that holds its claim, and a share for one that holds a claim it is joined to by an edge, or a public claim that one of its authors is credited on. Undo: `docs/runbooks/479-undo.sql`, before 476's (whose functions the share calls while 479 stands; then 475's), and before 469's and 456's (which refuse, `55000`, while 479 stands). |
| 480 | A claim an UPDATE makes embeddable again without a vector (current again, `telemetry` or `properties.event` removed) queues one embedding job in the same transaction, as 375 does for an insert. **No order against the binaries**; the drain's provider must own `claims.embedding`, as for 375. **It can deadlock with live claim inserts: [stop every claim writer](#upgrading-from-below-480-stop-every-claim-writer) first.** Its index build blocks writes to `jobs`, and so claim inserts, for one scan: on a large `jobs`, first run by hand, as a superuser, the file's `CREATE FUNCTION public.epigraph_embedding_job_claim_id`, then its `CREATE INDEX` as `CREATE INDEX CONCURRENTLY`, and check that the index is valid; 480 then keeps it and takes no lock on `jobs`. It refuses (`55000`, nothing changed) an index named `jobs_pending_claim_embedding_idx` that is INVALID or has another definition: `DROP INDEX CONCURRENTLY` it and re-run. The runner must be a superuser (`LKP03`, 42501), as for 335. `lock_timeout` 3s: a busy table fails it with nothing changed; re-run. Claims that came back before it get no job: run `embed_backfill`. |
| 482 | An edge between two public claims is owned by the group that owns its source claim; a session that does not write for that group is refused (`LNK01`, 42501). A world-owned source keeps the writer's group, and edges with an evidence or workflow end are unchanged. **Migrate first, then every binary in the same window**: a 482 binary's privatization apply and revert need `epigraph_edge_claim_source_owner`, and some workflow edits `epigraph_add_plan_claim_link` or `epigraph_remove_plan_step_link` (`42883` without them, nothing written), and an older binary fails a whole document ingest that links from another group's claim, where a 482 binary writes the rest and lists the link. **Precondition** (`55000`, nothing changed): `epigraph_edges_tenancy` is 413's body (`aab630ac54ca790bd6609a088ba5e572`) and `epigraph_publicize_claims` 455's (`e3a6c51fe83deecafe08e774fe401b8d`). No row is changed. Afterwards `decompose_claims --as-agent` skips a parent another group owns (`skipped_parent_not_written`); the maintenance run covers it. A workflow edit that links from a plan claim its caller does not write for goes through the new definer `epigraph_add_plan_claim_link` (same authority as the plan's `executes` edge; one `workflows.plan_claim_link_write` audit row per link), and a step inserted between two others takes out the `step_follows` link it replaces through `epigraph_remove_plan_step_link` (one `workflows.plan_step_link_remove` row per link), so an older binary's `claims:admin` `add_step` on a team's public plan is refused until it is replaced. Undo: `docs/runbooks/482-undo.sql`. |
| 483 | `analyses.input_evidence_ids` is dropped; an analysis's inputs are its `interpreted_by` edges. **At least one deploy AFTER the binaries that stopped using the column, never with them:** an older API or `experiment` CLI names it whenever it files or reads an analysis, and each of those statements then fails (`42703`). `epigraph-migrate` applies every pending file, so keep 483 out of the release that carries the code change. Check that every running binary is newer before applying, and **update every installed `experiment` CLI too**: it is not a service, and an old one fails on `analyze`. **Save the arrays first**, `id, input_evidence_ids` of every analysis whose array is not empty, to a private file: the undo does not bring them back. Run as a superuser or a maintenance login that owns the table (`42501` otherwise). **Precondition** (`55000`, nothing changed): no array names an existing evidence or claim row that has no `interpreted_by` edge onto its analysis; write the missing edge, or remove the id if it was never an input, and run it again. **Measure first** with the query in the migration's guard; references to rows that no longer exist go with the column and are counted in a NOTICE. It holds ACCESS EXCLUSIVE on `analyses` for the check and the drop (`lock_timeout` 3s; run it again on a timeout). Undo: `docs/runbooks/483-undo.sql`, BEFORE rolling back to a binary that names the column; the column comes back empty. |
| 484 | A row an operated agent attaches to a claim of a team its operator writes (the five tables of 479) takes the same claim row lock, first. **Order:** after 479, so with, or after, the binaries of #1495 as 479 says; none of its own. **Precondition** (`55000`, nothing changed): `md5(prosrc)` of `epigraph_attach_writer_owner()` is `18a52556785554d98d57116e3a726e1d` and of `epigraph_claim_frame_attach_lock()` `defbd21ec1e8168273e06c4eb8448096`. No row is changed and no table is locked. Afterwards such an attach waits for a transaction that holds its claim. Undo: `docs/runbooks/484-undo.sql`, before 479's (which refuses, `55000`, while 484 stands). |
| 485 | `tasks` becomes maintenance-only: FORCEd row security with one bypass-only policy, and the application role loses INSERT, UPDATE and DELETE on it (it keeps SELECT and reads no row). No row changes. An application session can no longer insert or update an edge with a `task` end (`23503`, the answer for an endpoint it cannot read). **Migrate before, or with,** the API binary that lists the table in `FORCE_PROTECTED_SET`: that binary refuses to serve where the table is not FORCEd. An older binary keeps serving; one that still has the task routes lists no task and is refused every write to one. **Precondition** (`55000`, nothing changed): the table carries no other policy and no tenancy column. `ACCESS EXCLUSIVE` on this table for an instant under `lock_timeout = '3s'`; re-run on a timeout. **Measure first:** the table's rows (`SELECT count(*), max(updated_at) FROM tasks`), the edges with a `task` end, and that nothing outside this repository uses the table on the application login. If edges with a `task` end exist, retire them on a maintenance session first: afterwards their owner can no longer retract or patch them. Undo: `docs/runbooks/485-undo.sql` after rolling the binary back, with `psql -v ON_ERROR_STOP=1` (without it psql prints a refusal and still exits 0). `epigraph-migrate` does not bring 485 back afterwards, because its `_sqlx_migrations` row stays: apply `migrations/485_tasks_maintenance_only.sql` again by hand with `psql -v ON_ERROR_STOP=1 -1`. Do not run `079-undo.sql` for this: it takes FORCE off every table. |
| 486 | A record of each new `decomposes_to` or `derived_from` link between a public claim and a group's claim, in `public_restatement_log`, readable on the maintenance DSN only. It refuses nothing. **No order** against the binaries or other migrations. `CREATE TRIGGER` on `edges` waits for open writers (`lock_timeout` 3s; re-run on a timeout). How to read it: `docs/tenancy.md`, "The restatement log". Undo: `docs/runbooks/486-undo.sql`, in any order; it keeps the table. |
| 488 | When a community membership ends, the community's stored scoped beliefs that counted the perspective are deleted by a trigger on `community_members`, whichever group owns the claim. **Apply before the binary built with it,** which leaves that cleanup to the trigger; an older binary keeps working on the migrated database. No row is changed; it takes SHARE ROW EXCLUSIVE on `community_members` for an instant (`lock_timeout` 3s; re-run on a timeout). Undo: `docs/runbooks/488-undo.sql`, binary first. |
| 489 | The retirement record gains a cause, the operator the retirer acted for, and whether it was written live or afterwards. **Apply before the binary built with it**: that binary names `retired_cause` in every supersession and reads it in `get_claim`, so without the column both fail (`42703`, nothing written). An older binary keeps working on the migrated database; its retirements get the operator and `live`, and no cause. The first binary that serves with 489 must contain #1574's follow-up (3af784f29): a build of `main` from before it records `correction` when the caller names no cause. **Install the `epigraph-operator` of the same build before the next `type-retirements --apply`**: an older one leaves `retired_provenance` NULL. `retirement-drift` lists such a record, when it has no edge, as `NO-EDGE` with a count of its own (`no_edge`) and exit 0. A precondition refuses (`55000`, nothing changed) unless `md5(prosrc)` of `epigraph_claims_retirement_record_guard()` is `b3b142bc66326542d82afe69bfa8044c`, of `epigraph_claims_retirement_record_integrity()` `6262188c53ea42eed520eed35b17b8f8` and of `epigraph_claims_reopen_audit()` `0e40f4ef18734a114152066a7a46124e`. Takes ACCESS EXCLUSIVE on `claims` for catalog changes only (no scan, no rewrite) and gives up after 3 s; re-run at a quiet moment. Undo: `docs/runbooks/489-undo.sql` after rolling the binary back, and before `446-undo.sql`, `440-undo.sql` and `398-undo.sql`. |
| 494 | The run columns of `experiments`, `hypothesis_id` nullable, and a guarded ledger row per recorded revision (`RUN01` to `RUN08`). **Migrate before the binary**: it reads the new columns. An older binary runs unchanged on a migrated database while no run without a hypothesis exists. **Precondition** (`55000`, nothing changed): `md5(prosrc)` of `epigraph_experiment_inherit_tenancy()` is `20522b2892c8b3627b0f9bc5aa190fb0`, of `epigraph_provenance_record_tenancy(text, uuid)` `aaffabe02d6907082ed7c9ae507a6a9b` and of `epigraph_agent_principal_reason(uuid)` `758b406d78f92be6584e5e31a602e19f`. **Check first** that `SELECT count(*) FROM provenance_log WHERE record_type = 'experiment'` is 0: no earlier code writes such a row, and the new unique index reads a revision number from each. No row is changed. Takes `ACCESS EXCLUSIVE` on `experiments` and `SHARE ROW EXCLUSIVE` on `agents` and `provenance_log` (writers wait) for one scan of `experiments` and one of `provenance_log`: run it at a quiet moment when the ledger is large. A lock not taken within 3 s aborts it with nothing changed; run it again. Undo: `docs/runbooks/494-undo.sql`, after rolling the binary back and before the undos of 475, 472, 457, 426 and 421; it refuses while a run without a hypothesis exists. |
| 496 | `edges` gets back two CHECKs of migration 001 that a table older than 001 can lack: `edges_no_self_loop` and `edges_relationship_not_empty`, each only where it is missing. **No order against the binaries.** No row is read or changed: they are added `NOT VALID`, so old rows that break a rule stay, but can then only be deleted, not updated (`23514`, also when only `valid_to` is set). **Before it**, list them and retire those that should be retired: `SELECT id, source_type, source_id, relationship, valid_to FROM edges WHERE (source_id = target_id AND source_type = target_type) OR length(trim(relationship)) = 0`. **Locks:** none where both stand; otherwise `ACCESS EXCLUSIVE` on `edges` for a catalog change whose time does not depend on the table's size. Reads and writes of `edges` queue behind it while it waits for running transactions, at most 3 s, after which it fails with nothing changed (retry at a quiet moment). **After it**, once no row breaks a rule: `ALTER TABLE edges VALIDATE CONSTRAINT <name>`, which scans the table under `SHARE UPDATE EXCLUSIVE` and blocks no read or write. Undo: `docs/runbooks/496-undo.sql`, in any order. |
| 500 | `relation_registry` gains `OPERATED_BY` and `MANUFACTURED_BY` (agent -> agent) and enforces the endpoint types of `associated_with` and `tests_hypothesis`. **No order against the binaries**: none reads the table. **Before it**, run the query in its header, which lists the edges of the four relations with other ends; the migration refuses while one exists (`55000`, nothing changed) and names the relation, the types and the count. Apply as a superuser, or as a role that reads every row of `edges` and owns `relation_registry` (`42501` otherwise, nothing changed; the maintenance login does not own it). **Locks:** it reads `edges` once and blocks no read or write of it. **After the binary restarts**, a wrong-typed edge of the four is refused at the writer (400 over HTTP). Undo: `docs/runbooks/500-undo.sql`, in any order. |
| 503 | The reason of an author merge and of its undo is one of a fixed list of codes (`epigraph_author_merge_reasons`), a merge closes no relation but a repeated authorship, and undoing one of several merges into a record leaves it the credits and the identity link that later ones gave it (`reopened_for_survivor` and `links_for_survivor` in the report). `same_orcid` is refused unless both records carry the same recorded ORCID. **After 476; no order against the binaries.** Install the `epigraph-operator` of the same build for `merge-authors`: an older one passes its text on and is refused (`AGM02`) with the list of codes. **Precondition** (`55000`, nothing changed): the four functions it re-states still have 476's bodies, by `md5(prosrc)`; the values are in the file. **Measure first** (maintenance connection, read-only): `SELECT count(*) FROM agent_merges` and `SELECT count(*) FROM agent_kept_distinct`. Rows made before it keep their text; where they should hold none, that is a separate decision. No row is changed, and it takes no table lock. Undo: `docs/runbooks/503-undo.sql`, before 476's, which refuses while 503 is in place. |
| 504 | The `epigraph_groups_reseal_required` gauge counts every group, through the definer `epigraph_groups_reseal_overdue()`, which returns that one number. **No order against the binaries**: an API built with it serves on a database below 504 and shows the gauge as `-1` (not measured) with a warning on each sample; an older API ignores it. After both are in place the gauge shows a number of 0 or more within one sample interval; if it stays at `-1`, run `epigraph-tenancy-backfill verify` (owner and EXECUTE). Count the overdue groups before the deploy: an existing alert on `> 0` may fire on the first sample. That alert ignores `-1`; an alert on `< 0` should require several sample intervals, because one failed read shows `-1` until the next good sample. Undo: `docs/runbooks/504-undo.sql`. |
| 505 | A workflow edit's link out of a plan claim its caller does not write for: a public link already stored is answered whatever its relationship, and `alternative_of` and `shifted_to` may be written. Any other new relationship is refused `WFO08` with a text that names the accepted ones. **No order against the binaries**: the signature is 482's, and a binary built before 505 answers `WFO08` as HTTP 500. **Precondition** (`55000`, nothing changed): `md5(prosrc)` of `epigraph_add_plan_claim_link` is 482's (`91687eba71a62eeccb77bce8da9fe021`). No table is locked and no row is changed. |
| 506 | The application role loses DELETE on `workflow_executions`, where it needs none; it keeps SELECT, INSERT and UPDATE. **No order** against the binaries or against 485. No row changes and no lock to wait for. **Measure first:** that nothing outside this repository deletes from the table on the application login. Undo: `docs/runbooks/506-undo.sql`, in any order. |
| 507 | When a record for `public_restatement_log` (486) fails, the server log gets a WARNING, without the statement's text at the default `log_min_error_statement`, and the client gets nothing. Which links are recorded does not change, and it still refuses nothing. **Order:** after 486, in the same run or a later one; none against the binaries. **Precondition** (`55000`, nothing changed): `md5(prosrc)` of `epigraph_edges_record_public_restatement()` is `ce7dbd343bba0e6da549683acd86295f`; where 486 was undone it changes nothing and says so with a WARNING, which a default run of `epigraph-migrate` does not print. To check: `SELECT to_regprocedure('public.epigraph_edges_record_public_restatement()') IS NOT NULL`; `false` means that no link is recorded. A failed record is not logged where `log_min_messages` is `error` or higher (its default is `warning`). It takes no lock on `edges`. While the recorder stands, take a strong lock on the log table (`ALTER`, `VACUUM FULL`) under a short `lock_timeout`: a link to record waits for it. Undo: `docs/runbooks/507-undo.sql`, in any order. |
| 508 | A community-membership removal whose cleanup (488) loses to a concurrent change (`40P01`, `40001`, `55P03`) is undone whole and can be repeated, instead of ending with a WARNING and a stale stored belief. **After 488; no order against the binaries:** the binary built with it answers such a removal 409 with `code: lock_conflict`, an older one 500, and nothing was removed in either case. **Precondition** (`55000`, nothing changed): `md5(prosrc)` of `epigraph_community_member_clear_folds()` is `45d1de9bc2a9b33605e701c5fa448c48`; afterwards it is `58bd34b71f4f88a471d3ceffc687d70c`. No row is changed and no table is locked. Undo: `docs/runbooks/508-undo.sql`, before 488's. |
| 514 | A restrictive read policy on `security_events`, `security_events_widening_repair_read`: the two rows in which the maintenance replay of a publicize, a share or a plan's revert keeps the claims it follows are read on the maintenance session only. **Apply before, or with, the binary** whose privatization revert refolds beliefs; an older binary runs unchanged on it. No row is read or changed. It takes a brief `ACCESS EXCLUSIVE` lock on `security_events` and gives up after waiting 3 s, with nothing changed (retry at a quiet moment). `/api/v1/audit/security` omits those rows. Undo: `docs/runbooks/514-undo.sql`, in any order. |
| 516 | Taking back a publication or a share (`narrow_claims`) hides the author names that act had shown, unless something else still names them to that audience. **No order against the binaries**: an older binary's take-back hides them too, and its answer does not list them; it refuses a rehearsal (`dry_run: true` goes without the `reason` it requires) and changes nothing; a binary of this release on a database without 516 hides nothing and lists nothing. **Needs 476 and 475.** **Precondition** (`55000`, nothing changed): `md5(prosrc)` of `epigraph_narrow_claims(uuid[], text, text)` is `20461e32e7b0904e52973dc4fe19cfa5` (455's). No row is changed; `CREATE TRIGGER` on `agents` and `CREATE POLICY` and `CREATE TRIGGER` on `security_events` wait at most 3 s for open transactions (`lock_timeout`; re-run on a timeout). The role must read every row of `security_events` (a superuser does; else `42501`, nothing changed). **Measure first** (maintenance connection): `SELECT count(*) FROM security_events WHERE event_type IN ('author.widened', 'author.scope_left')`: only rows written after 516 count, so an author name opened before it is not taken back and not listed; `scope-authors` can put it back. **Afterwards** a take-back that has authors to hide blocks writes to `edges` until it ends, and asks for a retry (`AGM12`, 40001) when it cannot get that lock within 3 s; a rehearsal does not take it. How long writers wait grows with the claims and their authors' edges: about 3 s for 500 claims with 150 authors on a test database. Undo: `docs/runbooks/516-undo.sql`, before those of 476 (which refuses, `55000`, while 516 stands), 475 and 455. |
| 517 | `epigraph_merge_authors` also takes a PUBLIC author record as the duplicate, when the canonical one is public too and public documents record the same ORCID on both (`AGM07` otherwise); the undo is the same call, and undoing an author merge also gives back a credit that a merge of two paper records, or a late write to a record merged earlier, had left closed as its repeat. The reason of a merge of two paper records and of its undo is a code (`epigraph_paper_merge_reasons`). **After 503; no order against the binaries**, but join no public records while an API, MCP server or ingest CLI from before this build runs a public ingest: it does not wait for the merge, and may credit the merged record. Merge no authors while a very large document is being ingested: the merge waits for an ingest of that author to end, and later ingests of the author wait for the merge. An undo does not wait for a running ingest: afterwards look at the documents ingested meanwhile, whose credits stay with the surviving record. Install the `epigraph-operator` of the same build: its `merge-authors` lists the documents that give each ORCID, and its `merge-papers` refuses a `--reason` that is no code before it connects, so change any prepared command that gives a text; an older one still records its text. **Precondition** (`55000`, nothing changed): the five functions it re-states have the bodies of 503, 476 and 406, by `md5(prosrc)`; the values are in the file. **Measure first** (maintenance connection, read-only) the ORCIDs that public documents record on more than one public author record, each a pair a person may look at: `SELECT count(*) FROM (SELECT e.properties->'ingest_written'->>'author_orcid' FROM edges e JOIN agents a ON a.id = e.source_id WHERE e.source_type = 'agent' AND e.target_type = 'paper' AND e.relationship = 'authored' AND e.visibility = 'public' AND a.scope_group_id IS NULL AND e.properties->'ingest_written'->>'author_orcid' IS NOT NULL GROUP BY 1 HAVING count(DISTINCT a.id) > 1) x`. No row is changed; older merge records keep their text. `ACCESS EXCLUSIVE` on `agent_merges` for a scan of that table (`lock_timeout` 3s; re-run on a timeout). Undo: `docs/runbooks/517-undo.sql`, before 503's, which refuses (`55000`) while 517 is in place; it refuses while a merge of a public record is not undone. |
| 518 | A `refines` or `derived_from` edge mints no belief-propagation factor, on insert or on a candidate's commit. **No order against the binaries**, but until the new binary runs, the dedup and supersede cascades of an older one still mint one when they move such an edge. **Precondition** (`55000`, nothing changed): `md5(prosrc)` of `epigraph_mint_edge_factor(edges)` must be `f081aa665438adec8835ea4e416ce80a` (417's). Factors minted before it stay, and belief propagation reads them, until an operator runs `epigraph-operator factor-audit --class D2`, then `--class C2` (a dry run of each first; `docs/runbooks/factor-audit.md`). C2 alone leaves every one that holds the slot of a belief-carrying edge. |
| 519 | A seal covers the `provenance_log` rows about the claim and its sealed evidence: their `patch_payload` and `content_hash` go into the claim's ciphertext and come back on unseal. Re-states 421's `epigraph_provenance_log_append_only()` to admit that change of a sealed record's rows, and nothing else; each such change writes one `security_events` row (`provenance_log.sealed_form`, no payload, no digest), and a trigger refuses an INSERT of a row already in its sealed form. **Migrate before the binaries built with it** (`epigraph-server`, `epigraph-operator`): on a database below 519 such a server refuses to seal a claim that has ledger rows (`P0001`), nothing written. An older server runs unchanged on a migrated database. **Signing key:** the server signs the ledger rows it seals and an unseal checks that signature, so a server without `EPIGRAPH_API_SIGNING_KEY_FILE` refuses (`409`, `SLP03`) to seal a claim that has ledger rows. When that key is rotated, record the old one as `rotated` with its window (the module doc of `crates/epigraph-api/src/edge_signer.rs`) and its claims still open; a claim sealed under a key that is REVOKED does not (`409`, `SLP02`), so unseal, or re-seal under a new server key, before a revocation. **Preconditions:** the function's body is 421's (md5 `245fcedf9fc0145e0c598338d1e7b034`), else `55000`, nothing changed. No row is read. **Lock:** SHARE ROW EXCLUSIVE on `provenance_log` until it commits (`lock_timeout` 3s, else `55P03`, nothing changed): ledger writers wait, readers do not. **Rolling the server back:** unseal first, with the newer server, the claims it sealed; an older one does not restore their ledger rows and leaves them, encoded, in the claim's `properties`. Undo, in this order: that unseal, the older binary, `docs/runbooks/519-undo.sql`, then 421's; the undo refuses (`55000`) while a ledger row is in its sealed form. |
| 523 | A workflow edit's new link out of a plan claim its caller does not write for: the plan's own order and nesting are written on the plan's authority as before; any other link, and an order or nesting between two claims that a live generation of the source claim's team, or of another team under the plan's name, executes and does not already have, takes a writer of the team that owns the source claim, or the audited `claims:admin` arm, and is otherwise refused `LNK01` (HTTP 403, nothing written). **No order against the binaries**, but **deploy the binary built with it soon after**: an older one does not name the admin act for a new generation, so a `claims:admin` caller's is refused where it states such a link out of a reused claim, and it refuses a step removal whose gap link takes that authority instead of leaving that link out. A withdrawn `step_follows` no longer orders a plan, in the outcome reports' `epigraph_plan_step_skeleton` (this file) and in the plan readers (the binary); until both are in, a report on a plan with one can prove fewer step indexes. Only a committed link (417) orders a plan or counts as one already stored. **Precondition** (`55000`, nothing changed): `md5(prosrc)` of `epigraph_add_plan_claim_link` is 505's (`b2d9be2ad0e1ec15b9ae52980a4729ce`) and that of `epigraph_plan_step_skeleton` is 364's (`2670c44286d954203fbfa26acfe39d0c`). No table is locked and no row is changed. |
| 524 | Three functions and one policy that let a workflow's rows move with its plan claims (`epigraph_workflow_plan_claims`, `epigraph_share_workflow_rows`, `epigraph_return_workflow_rows`, `security_events_workflow_share_privileged`). **Before the binaries**: `share_claims_with_team` and `narrow_claims` call them whenever a claim they are given is part of a workflow's plan, and fail (42883, nothing changed) without them. An older binary is unaffected. **Preconditions** (nothing changed): every function and column its bodies use exists (`55000`, naming what is missing); the applying role reads every row of `security_events` (`42501`); that table holds no `workflow.shared_with_team` or `workflow.returned_from_team` row (`55000`). No row is changed; plans split before it are listed by `epigraph-operator list-split-plans`, and a person completes their own by sharing the workflow. Undo: `docs/runbooks/524-undo.sql`, binaries first, before 396's. |
| 525 | The review queue's partial index on `claims` (`idx_claims_candidate_queue`), built CONCURRENTLY: it reads `claims` twice and blocks no write, but waits for every transaction already open. No order against the binaries. A cancelled build leaves an INVALID index of that name, which a re-run skips: `DROP INDEX CONCURRENTLY idx_claims_candidate_queue;` first. Undo: `docs/runbooks/525-undo.sql`. |
| 526 | The review queue's partial index on `edges` (`idx_edges_candidate_queue`), built CONCURRENTLY: it reads `edges` twice and blocks no write, but waits for every transaction already open. No order against the binaries. A cancelled build leaves an INVALID index of that name, which a re-run skips: `DROP INDEX CONCURRENTLY idx_edges_candidate_queue;` first. Undo: `docs/runbooks/526-undo.sql`. |
| 527 | A bug report takes the claim dedup lock of its `(content_hash, author)` pair before it stores its claim. **Apply after 272, and install the binaries of this build before it or together with it**: every order works and the signature does not change, but an older binary waits longer (below). **Precondition** (`55000`, nothing changed): `md5(prosrc)` of `epigraph_submit_bug_report` is `3f5baec5a21321826cb61d6e2053f099` (272's body). **Afterwards** it is `507c6724a35e57c54a30422c2a95f52b`. A report filed while a large ingest of the same agent runs waits for that ingest: a binary of this build refuses it after 3 s with an answer that says to retry, and an older one waits until the ingest ends or the session's `statement_timeout`, where on 272 it did not wait at all. No row is read or changed, and no table is locked. **Undo:** `docs/runbooks/527-undo.sql`, before `272-undo.sql`. |
| 530 | An UPDATE of an edge checks that an end exists only when it changes that end, changes what the edge declares, or changes who can read the edge by more than adding a co-owner; ending or editing an edge no longer needs both ends to be readable. Exception: a held edge (470) whose private end was deleted still refuses every update. An INSERT checks both, as before; the update half of an upsert follows the new rule. **Undoing an author merge** now also takes back most edges whose other end is gone. `edges_left` still lists one whose move would take an owner away. Two cases to know: (1) an edge stored public although its author node and its other end were private, whose other end is gone, now stops the whole undo (`23503`, nothing changed) where it used to be left and listed. Count first, with both queries in one session of the maintenance login (a member of `epigraph_maintenance`). Edges a later merge could take: `SELECT count(*) FROM edges e WHERE e.visibility = 'public' AND EXISTS (SELECT 1 FROM agents a WHERE a.scope_group_id IS NOT NULL AND ((e.source_type = 'agent' AND a.id = e.source_id) OR (e.target_type = 'agent' AND a.id = e.target_id)))`. The application role reads no private author node, so there this query answers 0 whatever is stored: accept its 0 only from a session in which the second query runs, which the application role may not run. Edges of merges that stand: `SELECT count(*) FROM agent_merges m, jsonb_each(m.moved_edges) j WHERE m.reverted_at IS NULL AND j.value ->> 'visibility' = 'public' AND j.value #>> '{now,visibility}' = 'group'`. Neither asks whether the other end is gone, so each is an upper bound: 0 means safe; (2) an edge the merge closed as a repeat, whose other end is gone, goes back to the author still closed, and the answer names it neither in `edges_left` nor in `reopened`. **No order** against the binaries. No table is locked and no row is changed. **Precondition** (`55000`, nothing changed): `md5(prosrc)` of `trigger_validate_edge_refs()` is `a5191bde7e69610743949890fb4f7495`; afterwards it is `2245f627060bd9d301f88bf701e4814d`. A staging or test database that ran an earlier version of this file has another body and another recorded checksum: rebuild it. Undo: `docs/runbooks/530-undo.sql`. |
| 531 | `same_source_papers(uuid, uuid)` (041) is dropped: nothing in this repository calls it. **No order** against the binaries. No row is changed and no table is locked. **Before it**, check for callers outside this repository; `SELECT oid::regprocedure FROM pg_proc WHERE prosrc ILIKE '%same_source_papers%' AND proname <> 'same_source_papers';` must return no row. A view or another object with a recorded dependency makes the migration fail (`2BP01`, nothing changed), but PostgreSQL records none for a call inside a PL/pgSQL body: such a caller would fail only when it runs. Undo: `docs/runbooks/531-undo.sql`. |
| 532 | An index on `claim_neighborhood_membership (neighborhood_id)` (`idx_claim_neighborhood_membership_neighborhood`), built CONCURRENTLY: a delete of themes or clustering runs finds each neighbourhood's memberships by it. **Before a large theme delete**, have 532, 534 and 535 in place. It reads the table twice and blocks no write, but waits for every transaction already open. **No order** against the binaries. A cancelled build leaves an INVALID index of that name: run `DROP INDEX CONCURRENTLY idx_claim_neighborhood_membership_neighborhood;` BEFORE running the migrator again ([recovery](#4-database-migrations)). Undo: `docs/runbooks/532-undo.sql`. |
| 533 | An index on `claim_neighborhood_membership (claim_id)` (`idx_claim_neighborhood_membership_claim`), built CONCURRENTLY: a seal, a change of a claim's owner or visibility and a delete of a claim find its memberships by it. It reads the table twice and blocks no write, but waits for every transaction already open. **No order** against the binaries. A cancelled build leaves an INVALID index of that name: run `DROP INDEX CONCURRENTLY idx_claim_neighborhood_membership_claim;` BEFORE running the migrator again ([recovery](#4-database-migrations)). Undo: `docs/runbooks/533-undo.sql`. |
| 534 | An index on `neighborhood_edges (neighborhood_a)` (`idx_neighborhood_edges_a`), built CONCURRENTLY: a delete of themes or clustering runs finds each neighbourhood's links by it. It reads the table twice and blocks no write, but waits for every transaction already open. **No order** against the binaries. A cancelled build leaves an INVALID index of that name: run `DROP INDEX CONCURRENTLY idx_neighborhood_edges_a;` BEFORE running the migrator again ([recovery](#4-database-migrations)). Undo: `docs/runbooks/534-undo.sql`. |
| 535 | An index on `neighborhood_edges (neighborhood_b)` (`idx_neighborhood_edges_b`), built CONCURRENTLY: the other end of 534's. It reads the table twice and blocks no write, but waits for every transaction already open. **No order** against the binaries. A cancelled build leaves an INVALID index of that name: run `DROP INDEX CONCURRENTLY idx_neighborhood_edges_b;` BEFORE running the migrator again ([recovery](#4-database-migrations)). Undo: `docs/runbooks/535-undo.sql`. |
| 537 | `source_artifacts` becomes maintenance-only: FORCEd row security with one bypass-only policy; the application role keeps SELECT and reads no row. On `activities` the application role loses DELETE and may change `ended_at` and `properties` only. No row changes. An application session can no longer create an edge onto a source artifact (`23503`); existing ones stay, and their owners can still end or edit them. **After 530. Migrate before, or with, the binaries:** the API server refuses to serve where the table is not FORCEd. The MCP server makes no such check and starts, so its start does not show that 537 is applied. An older binary keeps serving. **Measure first:** rows in `source_artifacts`, edges with a `source_artifact` end, and any client outside this repository that uses the application login to read or write `source_artifacts`, or to delete an activity or change another of its columns. It takes a brief `ACCESS EXCLUSIVE` lock on `source_artifacts` and gives up after 3 s with nothing changed. Undo: `docs/runbooks/537-undo.sql`, after the binary is rolled back. |
| 538 | Row security on `events` and `learning_events`, and column grants on `workflow_executions`: an application session reads an event only when it may read every claim and edge the event names, a `tool.invoked` event only when it is that event's agent, and a lesson only with its challenge and claims. An event that names no claim and no edge stays readable by every session. **After 530, and BEFORE the binaries built with it:** they call two functions it creates, and the API server refuses to serve where the tables are not FORCEd. The MCP server makes no such check: before 538 it starts, and its event reads that need those functions fail. So check `_sqlx_migrations`, not the MCP server's start. **Replace every older binary in the same window**, long-lived stdio MCP processes included, and the API binary promptly after the migration: on 538 an older one lists events by `since` and reads snapshots without the events about its caller's own private records. No row is read or changed, so its duration does not depend on the size of the tables. It takes `ACCESS EXCLUSIVE` on both tables for an instant and gives up after waiting 3 s, with nothing changed (every write path inserts an event: retry at a quiet moment). A login that reads the tables directly for operations or monitoring needs `epigraph_maintenance`; on the application role it now reads fewer rows, with no error. **Before applying, list the logins that read `events` (monitoring, reporting):** one that is a member of neither `epigraph_app` nor `epigraph_maintenance` gets 42501 on `events` afterwards, even with SELECT granted. **Slower event reads:** the rule runs in the query and again in the policy, so a page of events takes roughly 1.5 to 2 times as long; on a test database with 1 million events the largest page took 3.0 to 4.2 s (1.6 to 1.9 s before) and a page of 200 about 0.3 s (0.2 s before). Making a new edge onto an `event`, or re-pointing one there, needs an event the session reads. Undo: `docs/runbooks/538-undo.sql`, after rolling the binaries back. |
| 541 | The database's checks on a privatization plan count live admins of the target group (273's roster), as the API route and the dispatch check do: a membership that is stored but has lapsed is neither one of the two other admins nor an approver. Nobody gains a right. **Apply after 271 and 273.** No order against the binaries. **Precondition** (`55000`, nothing changed): `md5(prosrc)` is `b9cdfb9c07968e0da81db33cfcde0d48` for `epigraph_privatization_plan_guard` and `28e19600a25ee2c4455d846bf6eb36c2` for `epigraph_privatization_approver_guard` (081's bodies). **Afterwards** they are `1878e8a3aab5a7ea34b1908cdf43a6fb` and `de7b473aa77efb3434deeb84f3c5fd63`. No row is read or changed, and no table is locked; a stored plan is judged again only when its author, target, mode or approver changes. **Undo:** `docs/runbooks/541-undo.sql`, before `273-undo.sql` and `271-undo.sql`. |
| 542 | A match candidate is stored without the matcher's words (the rationale, and the text digests in its notes in `features`) when one of its claims is sealed, and the candidates of claims sealed already are cleared of them. That the verifier declined or failed on a pair stays noted, and a promotion of it is refused as before. **No order against the binaries.** An older binary's seal leaves the words that were stored before it: run the migration's last UPDATE again after such a seal. **Locks:** CREATE TRIGGER takes SHARE ROW EXCLUSIVE on `match_candidates` until the migration commits, so the matcher and the review queue's writers wait and readers do not; `lock_timeout` is 3s, so run it while no matcher or rerank run is writing. The UPDATE looks up the candidates of each sealed claim by index. **Undo:** `docs/runbooks/542-undo.sql`; it does not bring the words back. |
| 543 | Only a writer of a paper's owner group changes the paper's title, journal or source digest (`papers_update`'s `WITH CHECK`); who may read or lock a paper is unchanged. **Install the binaries of this build before it, or together with it**: they work on either policy, and an older binary's ingest or `POST /api/v1/papers` of a public document whose paper belongs to another group is refused (42501, nothing written) once this is in, also when the paper has its title and journal; the caller sees an internal error (HTTP 500). An older binary answers a `wait: false` ingest of such a document `queued` and then writes nothing: only its server log shows it. So replace every process of an older binary, long-lived ones too (a stdio MCP server runs the old binary until its client restarts it), and submit again the ingests that were queued through one after this went in. **Precondition** (`55000`, nothing changed): the policy is 246's. It takes `papers`' exclusive lock for a catalog change only (3 s `lock_timeout`; on 55P03 run it again). A public paper owned by the world group, as every paper older than 246 is, has no writer: an import no longer fills its missing title, journal or digest, and `epigraph_correct_paper_metadata` (376) corrects the first two. No row is changed. **Undo:** `docs/runbooks/543-undo.sql`, before `246-undo.sql`. |
| 544 | A link's tenancy is decided on ends it has locked (`epigraph_lock_edge_ends`, `FOR KEY SHARE`, workflows and then claims, each in id order), and a change of the owner or visibility of any row that can be an end waits for the links being written to it (trigger `zz_waits_for_links` on twelve tables), for the session's `lock_timeout`, or 5 s when it has none; then it fails (`55P03`, `VIS04`), which the services report as a conflict to retry (an author's record is waited for by 475's guard first, without that limit, as before). An UPDATE by an application session that would make a private link public is refused (`TEN11`, 42501), and so is an INSERT of a link stated private, between public ends, that names no group (`TEN12`, 23514). A link to an end the session does not see is answered as one to a missing end before anything is locked (trigger `edges_ends_exist`, 530's function). The plan edits lock their `workflows` row `FOR NO KEY UPDATE` (237's `epigraph_workflow_lock_readable` and `epigraph_workflow_record_outcome`), so they no longer stop a writer of links to the plan. **Order:** with 545, in one run. **Precondition** (`55000`, nothing changed): `md5(prosrc)` of `epigraph_edges_tenancy` is `7026f184b9f9fe1be462d7cb96479d54` (482's body), of the two functions of 237 `415e6b8e6452faa072144f2f7cba64fb` and `36c3a3aaccebd979f64d5d24d75526c9`; afterwards `8d6e3c62a545bef8c91a73ba54ed48b4`, `8bcb714cdc158cf2a7103fe24be57947` and `66269c7bd39485eec7575dea31f7536d`. Until the binaries of this build run, an older `evolve_step` that meets a writer of an `executes` link to the same step can be ended as a deadlock's victim (`40P01`, nothing written, retry). **Run it, and its undo, with the servers stopped:** each takes a lock on thirteen busy tables in one transaction, waits at most 3 s for the transactions that write them, and beside requests either side can be ended as a deadlock's victim (`40P01`). A run that times out or is ended changes nothing: run it again. No row is read or changed. **Undo:** `docs/runbooks/544-undo.sql`, after `545-undo.sql` and before `482-undo.sql` and `237-undo.sql`. |
| 545 | `publicize_claims`, `share_claims_with_team`, `narrow_claims` and the privatization batches lock the claims they move `FOR UPDATE`, in short turns (`epigraph_lock_claims_for_audience_change`), so a writer of links is not ended as a deadlock's victim by them; a take-back locks only the claims its caller could take back; they lock the plans that run those claims before them in the same way (`epigraph_lock_workflows_for_audience_change`). 524's two functions try for up to 1 s for a plan row a link holds. A take-back reads the links it judges by before it waits for a lock (`epigraph_links_before_take_back`), so one that lands during the wait does not refuse it and gets the new audience; the next request finds it. **Order:** after 544, in the same run, and BEFORE the binaries of this build, whose shares, take-backs and privatization batches call its functions (42883 without them); an older binary runs on it unchanged. Apply 546 in the same run: it holds the rule for the links of a claim's experiments, results and analyses. An act that finds its claims in use by an open transaction, a long ingest for example, is refused after 5 s (a batch after its `lock_timeout`, 3 s) with an answer that says to retry; nothing was changed. **Precondition** (`55000`, nothing changed): `md5(prosrc)` of `epigraph_lock_claims_for_share`, `epigraph_publicize_claims`, `epigraph_narrow_claims`, `epigraph_share_workflow_rows` and `epigraph_return_workflow_rows` is `0e8f3946cfb741cdf1932833f794e9f7`, `e47dfb11e4beefc1ba40992450049900`, `c8f39f660cd2c3c723464f3294e7722e`, `1ee5c40a372a6acaa82f0f8d42fb1cf1` and `5108e4b4b4e4a1eeb6f8dedabebedc6f`; afterwards it is `d5d5749499fa79806f91f8aad58592f7`, `e56658690b41d6a880ead9917acd280d`, `5c8ec34a6e20d37ecfb64b4581a3abf4`, `ed0566993820f74bea75602615b80a8c` and `e229d98208e46002e7c311d1cb211645`. No table is locked and no row changed. **Undo:** roll the binaries back, then `docs/runbooks/545-undo.sql`, before the undo of 544, 524, 516, 482 and 479. |
| 546 | When a claim moves, its links to an analysis, an experiment or a result, and the links of an analysis that concludes on it, of an experiment whose hypothesis it is and of that experiment's results, take the audience of both their ends. A private link with no recorded declaration that belongs to a group neither of its ends was private to keeps its own groups and is asked for its ends' as well; when that is more than two groups it is held (470) until there is room. A privatization plan notes such a link in `plan_kept_links` before it moves an end, and its revert gives it back from that note. This is the rule for the links named here, not for those of a claim's evidence (396, 516). A publish makes a claim or workflow link public only when the person who publishes, or the one who stated the link, writes for the group of the link's source (while agent scopes are armed, an agent needs a live `edge_write` scope there); otherwise the link keeps its pair, the claim is published, and the link is not counted in `edges_widened`. A privatization plan's revert gives back the links its apply recorded as public (`edge.apply` in `privatization_audit`), those its own target group or their own writer would own, and no others. When several plans keep a link private, each records it, and the last one reverted gives it back, unless the owner of its target took the target back in between. The team that owns the link (its source's) can take its own claim back and publish it again while a plan holds the other end: the plan's revert then gives the link back too, if its apply found the link (a private one is recorded as `edge.found`). The record is the new binary's. A plan applied by an older one, once reverted, leaves two kinds of link private although both ends are public again: a link of a team other than the plan's target group, and a link of a personal group with no recorded writer; a writer of the group can state it again. So count the applied and unreverted plans before the deploy, and revert those that are to be reverted anyway first. **Apply after 482 and 491, and before the binaries built with it:** their privatization jobs read `plan_kept_links` and fail without it (nothing is moved). An older binary works on it, but its plans take such links to the meet of their ends and note nothing. **Precondition** (`55000`, nothing changed): `md5(prosrc)` of `epigraph_propagate_tenancy` is `a1d8a5816a421a3fcebd213220fb4826` (491's). **Afterwards** it is `0593db6f8fed5aea43c041e2206408f8`. No row is changed. **Locks:** SHARE ROW EXCLUSIVE on `edges` until the migration commits, so link writers wait and readers do not; `lock_timeout` is 3s. **Undo:** `docs/runbooks/546-undo.sql`, before `491-undo.sql`, `482-undo.sql`, `472-undo.sql` and `426-undo.sql` (which refuse until then); in any order with the undos of 541, 542 and 547. Steps, in this order: (1) stop the API, the MCP servers and every other writer, keep the `epigraph-operator` and `drain_jobs` built with 546, and apply no plan. (2) With those two, revert the plans whose links are in `plan_kept_links` (`epigraph-operator privatization revert`, then `drain_jobs`); an older build does not read the table, so its revert does not give those links back. (3) Look at the rows that are left and note their `origin`: a row stays when another plan still holds an end of its link, when the link was decided about since, or when an earlier build with 546 moved one claim by two plans. (4) Run the undos, newest first: 547, 546, then 545 and 544 where they are in. 546's refuses (`55000`, nothing changed) while the table has a row, and names the applied plans that hold the links; for rows that cannot be cleared, set `epigraph.undo_546_drop_kept_links = 'on'` in its session, and those links stay as narrow as they are. (5) Install the older binaries and start them. |
| 547 | A plan's revert orders itself against a publish, share or take back by a number both draw while they hold the claim, not by when their transactions began. Making a sealed claim public is refused with the code `PRV02` (42501, as before), and a revert that meets it ends `failed` with the reason instead of being tried again; unseal the claim, then revert again. **Apply after 238 and 396.** No order against the binaries: an older binary ignores the number and the code, a newer one on an older database compares by time. **Precondition** (`55000`, nothing changed): `md5(prosrc)` of `epigraph_claims_block_widening` is `48728cf66ad07a7cae2d96a5f0577f5d` (238's). **Afterwards** it is `6b0150949f4b204bcd0234b9cc1f6b0a`. No row is changed. **Locks:** SHARE ROW EXCLUSIVE on `security_events` until the migration commits; `lock_timeout` is 3s. **Undo:** `docs/runbooks/547-undo.sql`, before `238-undo.sql`; in any order with the undos of 541, 542 and 546. |
| 554 | A writer can name the group that owns a new evidence row: an INSERT into `evidence` that gives `owner_group_id` and no `visibility`, which `EvidenceRepository::create_for_owner` writes. The session must have a principal and be able to add evidence for the group, and the claim must be public or the group's. Evidence on a team's claim is the team's: a session that can add evidence for the claim's team can name no other group there. Every refusal of a name has one text (`42501`, nothing written). A row that names nothing, or gives both columns, is stored as before. When an operator's or an admin's move narrows the claim, the row goes to the claim's group and stays that group's when the claim is published again; after `epigraph-operator restrict-claims`, `reown-reverse` on its manifest gives the named owner back. **Order:** after 484, and before any client that calls `create_for_owner` serves (without 554 the call refuses and writes nothing). No binary of this repository calls it. **Before it**, check for clients outside this repository that insert evidence on the application login with an owner and no visibility: the owner was ignored, now it counts. **Before that first client**, finish `epigraph-operator backfill-evidence-edges` (dry run: `to_write` 0): the duplicate check reads who filed a row from its oldest edge to the claim, and a row without one counts as filed by whoever links it first. **Precondition** (`55000`, nothing changed): `md5(prosrc)` of `epigraph_attach_writer_owner()` is `3a220e1e019cc18d4bdfff1202dd20e9`; afterwards it is `e8bc908fc0f4a93dbea58efea0708705`. No row is changed and no table is locked. Undo: `docs/runbooks/554-undo.sql`, before 484's (which refuses, `55000`, while 554 stands). |
| 555 | An act that gives claims new readers (publicize, share, a plan's revert, an operator's move), and the maintenance replay, ask `epigraph_unfollowed_feeders(uuid[], uuid[])` which claims feeding theirs another such act has yet to follow up, and derive what those give anew. An application session is told only of holders it writes, over sources, edges and BBAs it reads. 514's `security_events_widening_repair_read` lets bodies running as `epigraph_maintenance` read the `cascade.widening_continued` rows; no application session reads one. **Apply BEFORE the binaries of this build**: without the function a publicize, a share and a plan's revert fail (42883) and change nothing. The operator's commands and the replay look for it first and, without it, work as before 555 (`restrict-claims`, `regroup-claims` and `reverse` print a `NOTE without-555` line): a claim they move may show for a while a number that counts what another act has yet to follow up. An older binary does not call it. **After 415 and 514.** An act takes longer with each claim that feeds its claims and is not followed up yet, and holds its locks meanwhile (a publicize of one claim in a debug build: 1.15 s with 200 feeding claims all followed up, 29 s with 200 still open): do not run large moves or publish acts while a big replay is pending. **Precondition** (`55000`, nothing changed): the policy is 514's. It takes `security_events`' exclusive lock for a catalog change only (3 s `lock_timeout`; on 55P03 run it again). No row is read or changed. After it, `epigraph-tenancy-backfill verify` checks the function's owner and EXECUTE. **Undo:** `docs/runbooks/555-undo.sql`, after the binaries are rolled back and before `514-undo.sql`. |
| 556 | A live instance admin corrects the name of a public author record that a document ingest created (an author with an ORCID stays listed on each paper under that paper's spelling): `epigraph_correct_author_name`, called by `PUT /api/v1/admin/agents/:id/author-name` and the MCP tool `correct_author_name` (`claims:admin`), audited with both names. **Before the binaries of this build**: until it is in, the route and the tool fail and change nothing. An older binary does not call it. While admin scopes are armed the route and the tool correct nothing. A record whose `key_kind` is not `seed-derived` is refused as a principal (`AIL03`), an author's too. Needs 476. No row is changed. **Undo:** `docs/runbooks/556-undo.sql`; corrected names stay. |
| 560 | The maintenance role may delete rows of `cluster_centroids`, which `delete_empty_centroids --apply` needs on a maintenance login that is not a superuser. No order against the binaries: until it is in, that command's `--apply` is refused and changes nothing; its dry run works. The grant is skipped where the role `epigraph_maintenance` does not exist yet: after migrating, or after creating the role, check `has_table_privilege('epigraph_maintenance', 'public.cluster_centroids', 'DELETE')`. No row is read or changed; `lock_timeout` is 3s. **Undo:** `docs/runbooks/560-undo.sql`. |
| 564 | A seal that blanks a resolution blanks its labels too, except the server's own `resolution` and `telemetry`, which keep it out of embeddings (so of recall by meaning) and decomposition. **After** 471; no order against the binaries. **Precondition** (`55000`, nothing changed): `md5(prosrc)` of `epigraph_resolution_scrub` is `1f23bc543e4a2919f63ddae7f86054d6` (471's body); **afterwards** it is `3384bbc3e2c4fea2b692a3058abab982`. No row is read or changed and no table is locked: a resolution blanked before keeps the labels it has. **Undo:** `docs/runbooks/564-undo.sql`, before `471-undo.sql`. |
| 565 | The links that the cross-source matcher wrote about claims that are sealed when it runs lose its words (the rationale, and the text digests in the notes in `features`), and with them the signature and digest made over those words; links that a supersession or a merge moved to another claim are included. A seal by a binary of this build does the same itself. **Order:** none. After a seal by an older binary, run the file again. **Precondition** (`55000`, nothing changed): row security does not filter the login. No function, trigger, policy or grant changes; where no claim is sealed, no row does. It is safe to run again. **Undo:** `docs/runbooks/565-undo.sql`, which changes nothing: the words are not kept anywhere. |
| 568 | `epigraph_publicize_workflow_rows(uuid[], text)` and the policy `security_events_workflow_publicize_privileged`: a person who publicizes claims may name their workflow, and its rows, links between public ends and records become public with the plan. **Before the binaries**: `publicize_claims` calls it when `workflow_ids` is given, and fails (42883, nothing changed) without it; a call without `workflow_ids` does not need it. An older binary ignores `workflow_ids`: it publishes the claims and leaves the workflow in its group. **Precondition** (`55000`, nothing changed): every function and column its body uses exists, 524's plan function among them. No row is changed. Undo: `docs/runbooks/568-undo.sql`, binaries first, before 524's. |
| 569 | `narrow_claims` and the take-back of a workflow's rows run only under READ COMMITTED; any other level is refused (`VIS03`, nothing changed). The services use no other. **After 545.** No order against the binaries. **Precondition** (`55000`, nothing changed): `md5(prosrc)` is `5c8ec34a6e20d37ecfb64b4581a3abf4` for `epigraph_narrow_claims` and `e229d98208e46002e7c311d1cb211645` for `epigraph_return_workflow_rows`. Undo: `docs/runbooks/569-undo.sql`. |
| 570 | A document that a publicize or share opened with its claims goes back when `narrow_claims` takes them back, unless something outside the group relies on it; the answer's `documents` lists it. Documents opened before it is applied stay. **After 569, in the same run.** No order against the binaries, but a take-back running at that moment can make it fail with a deadlock or a lock timeout; nothing is applied then, run it again. An older binary does not list the documents. The migration role must read every row of `security_events` (42501 otherwise, nothing changed). **Precondition** (`55000`, nothing changed): the four functions it edits have the bodies its header names. Undo: `docs/runbooks/570-undo.sql`. |
| 572 | A `derives_from` edge mints no belief-propagation factor, on insert or on a candidate's commit, as 518 for `refines` and `derived_from`. **No order against the binaries**, but until the new binary runs, the dedup and supersede cascades of an older one still mint one when they move such an edge. **Precondition** (`55000`, nothing changed): `md5(prosrc)` of `epigraph_mint_edge_factor(edges)` must be `4f078c39ab4c00dd74f30702db712fb1` (518's). Factors minted before it stay, and belief propagation reads them, until an operator runs `epigraph-operator factor-audit --class D2`, then `--class C2` (a dry run of each first; `docs/runbooks/factor-audit.md`). **Undo:** `docs/runbooks/572-undo.sql`, before `518-undo.sql`. |
| 573 | The view `alternative_set`, and `alt_set_decisions` over it, leave out an `alternative_of` link whose `valid_to` has passed, as belief propagation already does. **No order against the binaries**: no belief and no served answer reads either view. It takes the view's exclusive lock for a catalog change only (3 s `lock_timeout`; on 55P03 run it again). No row is changed. **Undo:** `docs/runbooks/573-undo.sql`, in any order. |

The md5 values above are copied from the migrations' own preconditions. They
are properties of the public function bodies, not of any deployment.

### Upgrading from below 480: stop every claim writer

Migrations 450, 452, 475 and 480 can deadlock with transactions that write
claims. Each takes its table locks in an order a live writer can meet the other
way round:

| Migration | It holds | It then waits for | A writer that meets it |
|---|---|---|---|
| 450 | `edges`, against writes, once it has created its first trigger there | `edges` again, now against reads as well | has read `edges` and then writes it |
| 452 | `groups` | `claims`, `edges`, `evidence` | has written a claim and needs `groups` |
| 475 | the tables whose indexes it has built so far (`mass_functions`, then `claims`, then `edges`) | the next of them | writes two of them in another order |
| 480 | `jobs`, while it builds its index | `claims` | has inserted a claim and queues its embedding job |

452 can also deadlock with a session that only reads the map tables
(`atlas_map_runs`, `atlas_map_levels`, `atlas_layout_epoch`,
`atlas_map_epochs`), so stop the API and MCP servers, not only the processes
that write claims.

PostgreSQL ends a deadlock by failing either side with `40P01`. If it is the
migration, `epigraph-migrate` stops there; if it is the writer, a live write
fails.

A failed write is not always reported to the caller. An older server can answer
a claim write with success, store the claim and lose its `provenance_log` row;
the only trace is the warning `Failed to record provenance for claim creation`
in that server's log. If a writer did run beside these migrations, search the
old servers' logs for it.

So when the head is below 480, stop every process that writes claims before the
first migration, and start them again, on the new binaries, only after the last
one has applied. That is the API, every MCP server (stdio ones included), the
servers and workers of extensions, agents, ingest jobs, sweeps, and the
maintenance timers. A pause around these four alone is not enough: one
`epigraph-migrate` run applies every pending migration.

If a migration still ends with `40P01`, or with `55P03` after its 3 s lock wait,
it was rolled back whole and the ones before it stay applied. Find the session
that still writes, stop it, and run `epigraph-migrate` again.

Building the indexes of 475 and 480 by hand first (their rows above) spares the
migrations those scans. It does not replace the stop.

### Stricter start-up checks (no migration): check the JWT secret first

The API, and every MCP server that listens (`--listen`) with an
`EPIGRAPH_JWT_SECRET`, refuses to start with a secret that is blank, has fewer
than 5 different bytes, repeats one unit shorter than 16 bytes, is not valid
Unicode, or is the committed development literal with blanks or quotes around
it. A server that runs today on such a secret stops at its next restart. A
secret from `openssl rand -hex 32` passes. An MCP server on stdio does not check
the secret.

Before the restart, ask the NEW `server` binary about the keys of each running
process that holds the secret: the API, the listening MCP servers and the
extensions. `server --check-jwt-keys` applies the start's own check to
`EPIGRAPH_JWT_SIGNING_KEY` and `EPIGRAPH_JWT_SECRET`, opens no database and no
port, and prints `ok` (exit status 0) or the reason (exit status 1), never a key.
Run this as root, with the process id and the full path of the new binary:

```bash
python3 -I -c 'import os, sys; e = dict(v.split(b"=", 1) for v in open("/proc/" + sys.argv[1] + "/environ", "rb").read().split(b"\0") if b"=" in v); os.chdir("/"); os.execve(sys.argv[2], [sys.argv[2], "--check-jwt-keys"], {k: v for k, v in e.items() if k in (b"EPIGRAPH_JWT_SECRET", b"EPIGRAPH_JWT_SIGNING_KEY")})' <pid> <path to the new server binary>
```

The keys go from the running process to the check without being typed: they are
not in the shell's history, on a command line or on the screen. Do not set the
variable by hand for this.

- `EPIGRAPH_JWT_SECRET is empty` means that the process has neither key in its
  environment. That is right for an MCP server or an extension that verifies with
  a JWKS alone. A key given by `--jwt-secret`, or in a `.env` file beside the
  process, is not in its environment, so the check does not see it.
- The check ignores `EPIGRAPH_ALLOW_INSECURE_SECRET`.
- It answers for the environment the process was started with, not for an
  environment file edited since.

Replacing the secret ends every HS256 token it signed; restart the API and every
verifier together.

A variable the start-up checks read whose value is not valid Unicode refuses the
start and is named; it used to count as unset. Besides the keys and the settings
those checks parse, that holds for `EPIGRAPH_ASSERTION_V1`,
`EPIGRAPH_OAUTH_REDIRECT_ORIGINS` and `EPIGRAPH_REQUIRE_SIGNATURES` (API), and
for `RERANK_ENDPOINT` and the belief-mode flags (API and MCP; the flags also in
`drain_jobs` and the CLI wave bins).

### Broken HTTPS stops the API (no migration): check the TLS setting first

An API server with `EPIGRAPH_TLS_CERT` or `EPIGRAPH_TLS_KEY` set refuses to start
unless it can serve HTTPS with them. Before, it served plain HTTP when only one
was set, when a value was not Unicode, and always in a build without the `tls`
feature. A server that runs that way stops at its next restart. With neither
variable set nothing changes. A variable set to nothing (`EPIGRAPH_TLS_CERT=`)
counts as set.

Before the restart, ask the NEW `server` binary about the running process.
`server --check-tls` applies the start's own check, opens no database and no
port, and prints `ok: plain HTTP` or `ok: HTTPS` (exit status 0) or the reason
(exit status 1). The reason names the variable and the fault, and may name the
file, never key material. Run this as the service's user, so that the files are
read with its permissions, with the process id and the full path of the new
binary:

```bash
python3 -I -c 'import os, sys; p = "/proc/" + sys.argv[1]; e = dict(v.split(b"=", 1) for v in open(p + "/environ", "rb").read().split(b"\0") if b"=" in v); os.chdir(p + "/cwd"); os.execve(sys.argv[2], [sys.argv[2], "--check-tls"], {k: v for k, v in e.items() if k in (b"EPIGRAPH_TLS_CERT", b"EPIGRAPH_TLS_KEY")})' <pid> <path to the new server binary>
```

If it refuses and a proxy terminates TLS, unset both variables; to serve HTTPS,
repair them. Unsetting them is also the way back to plain HTTP.

### An analysis recorded between 472 and its binary

A binary built before 472 names no conclusions, so an analysis it records on a
472 database is readable to its writer's own group only. The simplest way to
have none is to stop the API and MCP servers across the migration. Otherwise,
once the new binary runs, repair them as the maintenance role (dry run first:
the inner `SELECT` alone lists them):

```sql
UPDATE analyses a
   SET concluded_claim_ids = k.ids, owner_group_id = d.g, visibility = d.v
  FROM (SELECT e.source_id AS id, array_agg(DISTINCT c.id ORDER BY c.id) AS ids
          FROM edges e
          JOIN claims c ON c.id = e.target_id
          JOIN analyses x ON x.id = e.source_id AND x.concluded_claim_ids = '{}'
         WHERE e.source_type = 'analysis' AND e.target_type = 'claim'
           AND e.relationship = 'concludes'
           AND x.created_at >= '<when 472 was applied>'
           AND e.created_at <= x.created_at + interval '1 minute'
         GROUP BY e.source_id) k
 CROSS JOIN LATERAL (SELECT x.agent_id, x.owner_group_id FROM analyses x WHERE x.id = k.id) o
 CROSS JOIN LATERAL epigraph_analysis_conclusion_tenancy(k.ids, o.agent_id, o.owner_group_id) d
 WHERE a.id = k.id;
```

The time bounds matter: a `concludes` edge written later, by anyone who may
write an edge, must not decide who reads the analysis. The analysis's edges stay
readable to its writer's own group only.

### A new `ingest_git`: the API server first

Install the API server of the same build first, then
`scripts/git_ingest_reconciler.py`, then `ingest_git`. No migration is involved.

A live `ingest_git` run with `--pr-ingest` or `--agent-key per-author` asks
`GET /api/v1/agents/author-naming` before it writes, and requires the answer of
its own build. `commit_claims` is one part of it, and each claim listed there
carries `replaced`. An older server fails the run with `decode author check,
nothing was written`:

- one that does not send `commit_claims` fails every such run;
- one that sends it without `replaced` fails a `--pr-ingest` run only when a
  claim already names one of its commits, so a first import that succeeds does
  not show that the server is new enough.

To roll back, take `ingest_git` back before the API server.

### Releasing 439 and 440

`epigraph-migrate` (and `EPIGRAPH_MIGRATE_ON_BOOT`) applies every migration its
build holds, and has no option to stop at one. A build that holds both 439 and
440 therefore cannot apply 439, wait for the binary that records the borrow,
and then apply 440. Use one of the two procedures below.

What must not happen is an HTTP `epigraph-mcp-full` that does not record its
borrows (a build without 439) serving on 440. On such a server a `claims:admin`
caller's borrowed supersede is refused, but its borrowed retraction or dedup
succeeds and names the server's agent, not the caller, as the retirer, with no
`claims.admin_borrow` row.

Both procedures need, before they start:

- the ownership P3 change (a supersede credits its writer) live in the API and
  in every copy of the MCP server, stdio copies included. A release that would
  introduce P3 together with 439 is covered by neither: release P3 first;
- the measurement and the body checks that rows 439 and 440 name;
- `EPIGRAPH_MIGRATE_ON_BOOT` unset on every unit, or the first restarted API
  applies both migrations early.

**(a) Two releases.** Nothing is stopped for longer than a restart.

1. Build every binary from a commit that holds 439 and not 440. Run its
   `epigraph-migrate`: the marker line must say `binary_head=439`.
2. Register the MCP server's agent (row 439's command, with this build's
   `epigraph-operator`), then deploy this build's binaries. The server now
   records every borrow.
3. Build from a commit that holds 440, run its `epigraph-migrate`, run its
   `epigraph-tenancy-backfill verify`, then deploy its binaries. The binaries
   of step 2 keep working on 440.

**(b) One release that holds both.** The HTTP MCP server is down from step 1 to
step 5.

1. Stop every HTTP `epigraph-mcp-full` listener and check that none is left
   running.
2. Run the new `epigraph-migrate`. It applies 439 and 440.
3. Run the new `epigraph-tenancy-backfill verify`: `epigraph_maintenance` must
   own `epigraph_admin_borrow_caller(uuid)`.
4. Register the MCP server's agent with the new `epigraph-operator`. The role
   does not exist before 439, so this cannot be done ahead of the window.
5. Start the new MCP server, then deploy the API, the stdio copies and the CLI
   and timer binaries. If step 4 was refused, the server may still start: every
   borrow then answers `ABR02` and writes nothing, and nothing else changes.

In (b) only the HTTP MCP listeners have to stop. The other writers that retire
claims, and the timers, may run on through the window **on their old build**.
None of them borrows, so on 439 and 440 each names its caller as before:

| Writer | Why it may keep running |
|---|---|
| HTTP API (supersede, dedup, retract, workflow evolve and deprecate) | acts on the caller's own stamp; it never borrows the server agent's |
| stdio copies of `epigraph-mcp-full` | the borrow needs an HTTP token; over stdio there is none, so a claim the agent does not write is refused |
| `epigraph-operator` and the dedup sweep, on the maintenance DSN | their retiring statement names the acting agent itself |
| `replay_deferred_cascades`, `drain_jobs` | retire no claim: they finish acts already committed and run queued jobs |

The **new** build of any of these must not run before step 2 has finished:
every retirement it makes calls 440's reader and fails with `42883`, nothing
written. This covers files that a scheduled job or an agent container picks up
by path, so replace those after the migration too.

**Rolling back.** With every HTTP MCP listener stopped, run `440-undo.sql`
before an MCP server older than 440 that does not record the borrow serves
again; then `439-undo.sql` if 439 is to go too. Roll the other binaries back
before `440-undo.sql`, as its header says.

### Migration 175: one spelling for the case-folded edge relationships

175 makes `supports`, `contradicts`, `corroborates` and `refutes`
spelling-blind in the schema (`edge_to_factor_type` and the matcher's unique
index), and the writers store the lower-case spelling. If a binary built with
this change writes against a database WITHOUT 175, then every matcher
`corroborates` edge written in that gap:
- gets NO belief-propagation factor, permanently (`edges_auto_factor` is
  AFTER INSERT only, and nothing backfills);
- falls outside 090's unique index predicate.

A `decompose_claims --retarget --apply` against an API without the change
POSTs lower-case `contradicts` and gets 400.

1. **Apply 175 first**, with `epigraph-migrate`, and confirm that the marker's
   `db_head` is at or above 175. 175's header says "Only epigraph-api applies
   migrations (at boot)". That describes builds where the API migrated at
   boot. At this tree, `epigraph-migrate` applies migrations, and the API does
   only with `EPIGRAPH_MIGRATE_ON_BOOT` set. The requirement is the same:
   175 is on the database before any writer built with the change runs.
2. **Then** deploy the writers: the API, `epigraph-mcp-full`, `drain_jobs`
   (which runs the job handlers 175's header calls `epigraph-jobs`) and
   `decompose_claims`.
3. **Then**, optionally, fold legacy rows with
   `docs/runbooks/edge-relationship-casefold.sql`: on the migration DSN, in
   a quiet window, after a fresh full backup. Its undo is
   `edge-relationship-casefold-undo.sql`, which restores from the backup table
   the fold wrote.

**Precondition** (read-only, expected zero rows). A pair holding both
spellings of an in-force matcher edge fails the index CREATE, and the
migration fails:

```sql
SELECT LEAST(source_id,target_id) AS a, GREATEST(source_id,target_id) AS b,
       lower(relationship::text) AS rel, count(*)
  FROM public.edges
 WHERE lower(relationship::text) IN ('corroborates','contradicts')
   AND source_type = 'claim' AND target_type = 'claim'
   AND properties->>'source' = 'cross_source_matcher'
   AND valid_to IS NULL
 GROUP BY 1,2,3
HAVING count(*) > 1;
```

Undo: re-run 011's `edge_to_factor_type` body and 090's index statement.
Both files are unchanged and re-runnable. A factor backfill for `corroborates`
/ `refutes` edges that have no factors row is a separate decision, not part
of 175.

### Every upgrade: a calibration change needs a belief recompute

The cached DS beliefs on `claims` are folded under the served belief profile,
which is built from the calibration (`epigraph-engine`'s `belief_profile.rs`).
Nothing recomputes them when the calibration changes, so they stay on the old
profile until recomputed (backlog `4d14e902`, ruling `a2162099`). On every
upgrade:

1. **Diff the calibration the new release serves against the deployed one.**
   With `CALIBRATION_PATH` set, diff the file the new units will read against
   the one the running units read. With it unset, the binaries serve the
   `calibration.toml` compiled into them:
   `git diff <deployed commit> <new commit> -- calibration.toml`. No change:
   skip this section.
2. **Roll the release out.** A process reads the calibration once, at its
   first use, so the API, the MCP servers and every job or timer binary that
   writes beliefs must restart on the new one, with the same
   `CALIBRATION_PATH`.
3. **Confirm the maintenance session serves the API's calibration.** Each
   recompute run loads the calibration itself, and nothing checks that it is
   the API's: the writing runs compare only the belief modes with the API's
   `/health`, and no calibration identity is served. So, before any writing
   run, check by hand that the session runs the binaries of the commit the API
   runs, that its `CALIBRATION_PATH` is the API unit's value (or unset in
   both), and that the file's checksum (`sha256sum`) equals the one the API
   reads. A file that does not load is logged (`CALIBRATION_PATH could not be
   loaded; serving the calibration compiled into this binary`) and the run
   goes on under the compiled-in calibration: if a run logs that line, stop it
   and undo what it wrote with `restore_belief_cache --from <its wave file>`.
4. **Then recompute the cohort on the maintenance session**, from the NEW
   build and with the API's belief modes:
   * Under `EPIGRAPH_ATOM_FOLD=legacy` (the default): `recompute_claim_belief`
     over every current claim with a cached belief
     (`SELECT id FROM claims WHERE is_current AND pignistic_prob IS NOT NULL`
     on the maintenance DSN), each run with its own `--snapshot <wave file>`
     and the disk gate ([section 5](#pool-sizing-and-the-recompute-binaries)).
     It is not a calibration-only refold: it recomputes each claim from its
     owner frame (the binary's "Frame handling"), so it can also re-point a
     claim's `belief_frame_id` and pick up drift unrelated to the calibration.
     Its `--dry-run` only counts the ids, so run a small sample first and
     read its wave file (`before` and `written`, `belief_frame_id` included)
     before running the rest. A bad run is undone with
     `restore_belief_cache --from <wave file>`.
   * Under an atom fold: `recompute_betp` waves, `--role standalone`, then
     `--role leaf` under `aef`. Take the baseline S0 first, before any wave
     writes (`belief_snapshot --out <S0 file>`; it never overwrites a file).
     Review each wave with `recompute_betp --dry-run --role <role> --s0 <S0
     file>`, then write it with `--snapshot <wave file> --wave <name>
     --disk-path <path> (--disk-check-cmd <cmd> | --no-backup-check)`, one
     wave file per wave.

The recompute refolds the stored rows. It does not rewrite rows built from
the profile's write-time constants (the edge-factor parameters and the DS
write path's bounds; `belief_profile.rs`, "Where it applies"), which keep the
profile they were written under.

A frame or perspective override is not covered here: under the same ruling
the override writer (backlog `8773a687`, not built yet) must schedule the
affected frame's recompute in the same act, or refuse the write.

## 12. Undo scripts and rollback order

There is no `sqlx migrate revert` in this tree, and `migrations/` holds no
`.down.sql` files. The undo for a migration is either a script under
`docs/runbooks/` or a statement list in the migration's own header. Run
undos on the migration DSN, in one transaction unless the script says
otherwise. Before each one, roll back the binaries its header names. A
`_sqlx_migrations` row usually stays after an undo, so re-introducing the
change is a new migration. While the row stays, `epigraph-tenancy-backfill
verify` fails for each function it checks that the undo dropped: that is the
undo, not damage.

| Script | Undoes | Run it before | Notes |
|---|---|---|---|
| `070-undo.sql` | 070 and 071 (tenancy triggers, the ownership shim) | — | |
| `074-undo.sql` | 074 | — | 074 is a one-way door. Read this before applying 074 to anything you cannot rebuild. |
| `079-undo.sql` | FORCE on every protected relation (the kill switch) | — | Run the copy from the tree you are rolling back to, and finish with its VERIFY query. A stale copy leaves a partially FORCEd set, and the API then refuses to boot. |
| `084-undo.sql` | 084 (recreates the EMPTY shape of `ownership` only) | — | 084 is a one-way door. |
| `489-undo.sql` | 489 (restores 440's guard body, 446's two bodies and 398's and 446's triggers; drops the three columns and their CHECKs) | `446-undo.sql`, `440-undo.sql`, `398-undo.sql` | Roll back the binary built with 489 first: it names a dropped column. Discards every recorded cause, operator and provenance. Refuses while a later body of any of the three is in place. |
| `440-undo.sql` | 440 (restores 439's claims trigger body, 398's retirement record guard and 432's act-edge guard; drops the reader of the borrow record) | `439-undo.sql`, `432-undo.sql`, `398-undo.sql`, `389-undo.sql` | Roll back the binaries that call the reader first, but keep the HTTP MCP server stopped until this has run if the one going back does not record its borrows ([Releasing 439 and 440](#releasing-439-and-440)). Refuses while a later body of any of the three is in place. |
| `439-undo.sql` | 439 (restores 389's trigger body and 398's deferral definer; drops the borrow recorder, `admin_borrow_acts` and its audit policy) | `398-undo.sql`, `389-undo.sql` | Refuses while 440 is in place, or while a later body of either function is. Roll back the binary that records the `claims:admin` borrow first. Narrows `system_agents_role_known` back only while no 'mcp-server' row is registered. |
| `389-undo.sql` | 389 (restores 185's body) | `185-undo.sql` | |
| `185-undo.sql` | 185 (restores 153's body) | `153-undo.sql` | |
| `153-undo.sql` | 153 (restores 123's body) | `123-undo.sql` | |
| `180-undo.sql` | 180 (restores 166's registration body) | `166-undo.sql` | Removes 180's guard on the registration's role-attachment copy too. |
| `166-undo.sql` | 166 | — | Roll back every `epigraph-mcp` built against 166 first. |
| `169-undo.sql` | 169 | `129-undo.sql` | |
| `149-undo.sql` | 149 | removing 122's functions | Every allowlisted client's agent becomes unbound (`OPL01` once armed). |
| `132-undo.sql` | 132 (closes the elevation gate) | every other elevation undo | |
| `131-undo.sql` | 131 | `130-undo.sql` | |
| `130-undo.sql` | 130 (archives the acts) | `129-undo.sql`, `123-undo.sql` | |
| `129-undo.sql` | 129 | `128-undo.sql` | Returns standing custodian reads at once on an armed database. |
| `128-undo.sql` | 128 (disarms through its own audit first) | `127-undo.sql` | |
| `127-undo.sql` | 127 (archives the log into `security_events`) | `126-undo.sql`, `125-undo.sql` | |
| `126-undo.sql` | 126 (per table, resumable) | `125-undo.sql` | |
| `125-undo.sql` | 125 | `124-undo.sql` | Refuses while any policy reads `epigraph_is_elevated()`. |
| `124-undo.sql` | 124 | — | Every human enrolls again afterwards. |
| `123-undo.sql` | 123 | — | Lists the holders granted after 123, to re-grant by hand. |
| `194-undo.sql` | 194 | — | A `delete-frames` built for 194 then fails on a frame that holds a retracted row ("function does not exist"), with nothing written. |
| `254-undo.sql` | 254 (drops `epigraph_edges_reach`) | — | Roll back every binary built against 254 first: it refuses each cycle-checked `link_hierarchical` call (`42883`) without the function. Afterwards the cycle guard is per viewer again. |
| `455-undo.sql` | 455 (restores 430's share, 413's publicize and 396's narrow) | `430-undo.sql`, `413-undo.sql`, `396-undo.sql` | Refuses over any other body. Share, publicize and narrow then ask what 430, 413 and 396 asked. |
| `456-undo.sql` | 456 (restores 455's share, drops the four-argument form) | `455-undo.sql` | Roll back the binary built with 456 first: its shares call the dropped form. Refuses over any other body. Shares already made keep the revisions they moved. |
| `482-undo.sql` | 482 (restores 413's edge tenancy and 455's publicize, drops the `LNK01` guard) | `455-undo.sql`, `413-undo.sql` | Roll back every binary built with 482 first: its privatization apply and revert, and some workflow edits, call the dropped functions. Refuses over any other body. Edges written while 482 stood keep their owner. |
| `486-undo.sql` | 486 (drops the restatement log's triggers and function) | — | Keeps `public_restatement_log` and its rows. `epigraph-migrate` does not run 486 again, and the file cannot be run by hand while the table exists: bringing the record back is a new migration that keeps the table. |
| `505-undo.sql` | 505 (restores 482's `epigraph_add_plan_claim_link`) | `482-undo.sql` | No binary needs rolling back. Refuses over any other body. Links written while 505 stood stay. |
| `507-undo.sql` | 507 (restores 486's recorder body) | — | Changes nothing where `486-undo.sql` has run. Refuses over any other body. |
| `514-undo.sql` | 514 (drops the policy) | — | Re-states no other policy and changes no row. |
| `523-undo.sql` | 523 (restores 505's `epigraph_add_plan_claim_link` and 364's `epigraph_plan_step_skeleton`) | `505-undo.sql`, `482-undo.sql`, `364-undo.sql` | No binary needs rolling back. Refuses over any other body. Links written while 523 stood stay. |
| `530-undo.sql` | 530 (restores 001's `trigger_validate_edge_refs`) | `271-undo.sql` | First undo any later migration that hides rows which edges name: those edges cannot be ended while 001's body stands. Refuses over any other body. |
| `537-undo.sql` | 537 (drops the policy, returns the `activities` grants) | `530-undo.sql` | Roll the binaries back first: the API server refuses to serve where the table is not FORCEd (the MCP server starts). Every application session then reads every source artifact again. Refuses over a later policy on either table. |
| `538-undo.sql` | 538 (drops the policies and functions, takes both tables out of row security, restores the table-wide UPDATE on `workflow_executions`) | `125-undo.sql`, `250-undo.sql`, `450-undo.sql`, `499-undo.sql`, `530-undo.sql` (each is refused while 538 is applied) | Roll the binaries back FIRST: one built with 538 calls its functions, and the API server refuses to serve without FORCE (the MCP server starts, and its event reads fail). Refuses over a policy that is not 538's. Changes no row. |
| `541-undo.sql` | 541 (restores 081's two guards on `privatization_plans`) | `273-undo.sql`, `271-undo.sql` | No binary needs rolling back. Refuses over any other body. The database's own check then counts a lapsed admin again; the API route and the dispatch check do not. |
| `542-undo.sql` | 542 (drops the trigger and its function) | — | No binary needs rolling back. Refuses over any other body. The words that 542 or a seal cleared do not come back. |
| `543-undo.sql` | 543 (restores 246's `papers_update`) | `246-undo.sql` | No binary needs rolling back. Refuses over any other policy. |
| `544-undo.sql` | 544 (restores 482's `epigraph_edges_tenancy` and the row lock of 237's two outcome functions; drops the triggers and three functions 544 added) | `482-undo.sql`, `237-undo.sql` | No binary needs rolling back for it, but run it with the servers stopped, as 544 itself. Run `545-undo.sql` first: refuses while 545's lock functions stand, and over any other body. |
| `545-undo.sql` | 545 (restores what it replaced in 479's, 482's, 516's and 524's functions, drops its own five) | `544-undo.sql`, `524-undo.sql`, `516-undo.sql`, `482-undo.sql`, `479-undo.sql` | Roll back every binary built with 545 first: its shares, take-backs and privatization batches fail without the functions. Refuses over any other body. |
| `546-undo.sql` | 546 (restores 491's `epigraph_propagate_tenancy`; drops the trigger on `edges` with its function and the table `plan_kept_links`) | `491-undo.sql`, `482-undo.sql`, `472-undo.sql`, `426-undo.sql`, `356-undo.sql` | Stop the API, the MCP servers and every other writer first, and keep the `epigraph-operator` and `drain_jobs` built with 546: with them revert every applied plan that has a row in `plan_kept_links` and let `drain_jobs` finish, then look at the table again, then run this file, and only then install and start the older binaries. While the table has a row it refuses (`55000`, nothing changed) and names the plans that hold the links. For rows that cannot be cleared, set `epigraph.undo_546_drop_kept_links = 'on'` in the session: those links then stay as narrow as they are, and a binary built with 546 can no longer revert such a plan. An older binary reverts a noted plan without giving the noted links back, before this file too. Refuses over any other body. Links keep the audience they have. |
| `547-undo.sql` | 547 (restores 238's `epigraph_claims_block_widening`; drops the trigger on `security_events` with its function) | `238-undo.sql` | No binary needs rolling back. Revert no plan while acts on its claims may be running. Refuses over any other body. |
| `554-undo.sql` | 554 (restores 484's `epigraph_attach_writer_owner`) | `484-undo.sql` | No binary of this repository needs rolling back; a client that calls `create_for_owner` is refused until 554 is back, and writes nothing. Refuses over any other body. Rows stored for a named group keep it. |
| `555-undo.sql` | 555 (drops `epigraph_unfollowed_feeders`, restores 514's policy) | `514-undo.sql` | Roll back every binary built with 555 first: its publicize, share and plan revert fail without the function; its operator commands and replay go on without the answer. Refuses over any other body or policy. |
| `556-undo.sql` | 556 (drops `epigraph_correct_author_name`) | — | No binary needs rolling back: the route and the tool of a newer one then fail and change nothing. Corrected names stay; the audit rows hold the old ones. |
| `560-undo.sql` | 560 (takes DELETE on `cluster_centroids` back from `epigraph_maintenance`) | — | No binary needs rolling back: `delete_empty_centroids --apply` is then refused on a maintenance login that is not a superuser. Centroids it deleted do not come back. |
| `564-undo.sql` | 564 (restores 471's `epigraph_resolution_scrub`) | `471-undo.sql`, which drops the function | No binary needs rolling back. Refuses over any other body, also when 471 was undone first: then nothing of 564 is left. Labels that a seal blanked do not come back. |
| `565-undo.sql` | nothing (565 only took words and attestations off links) | — | No binary needs rolling back. What 565 or a seal took off a link cannot be restored. |
| `568-undo.sql` | 568 (drops `epigraph_publicize_workflow_rows` and its policy) | `524-undo.sql`, `363-undo.sql`, `240-undo.sql` | Roll the binaries back first: a publicize that names a workflow fails without the function. Changes no row: a published workflow stays public. |
| `569-undo.sql` | 569 (takes the isolation check out again) | `545-undo.sql` | No binary needs rolling back. Refuses over any other body: run `570-undo.sql` first. |
| `570-undo.sql` | 570 (restores the four bodies it edited; drops its functions, policy, trigger and two columns) | `569-undo.sql`, `545-undo.sql`, `516-undo.sql`, `406-undo.sql` | No binary needs rolling back. Refuses over any other body. A document that went back stays in its group. |
| `572-undo.sql` | 572 (restores 518's `epigraph_mint_edge_factor`) | `518-undo.sql` | No binary needs rolling back. Refuses over any other body. A `derives_from` edge written while 572 stood stays without a factor. |
| `573-undo.sql` | 573 (restores 042's `alternative_set`) | — | No binary needs rolling back. |
| `edge-relationship-casefold-undo.sql` | the case-fold data runbook | — | Does not undo 175, and does not need to. |

Chains to keep in order:

- **440 → 439 → 389 → 185 → 153 → 123**, with **130** (and 131 before it) also before 123.
- **541 → 273**, and **541 → 271.**
- **543 → 246.**
- **545 → 544 → 482**, **544 → 237**, and 545 also before 524, 516 and 479.
- **546 → 491**, and 546 also before 482, 472, 426 and 356; **547 → 238**. The files of
  544 to 547 were applied in one run: undo 546 first, then 545, then 544; 547 at any point.
- **554 → 484 → 479.**
- **555 → 514.** 554 and 555 share no body, so those two go in either order.
- **564 → 471.** Re-applying 471 alone restores its `epigraph_resolution_scrub` body: re-apply 564 after it.
- **568 → 524 → 396.**
- **570 → 569 → 545 → 516**, and 570 also before 406.
- **572 → 518 → 417.**
- **523 → 505 → 482 → 455 → 413** (and 456 before 455); **523 → 364**.
  Re-applying 482 alone restores its `epigraph_add_plan_claim_link` body: re-apply 505 after it, then 523.
  Re-applying 505 alone restores its own: re-apply 523 after it.
- **180 → 166.**
- **169 → 129 → 128 → 127.**
- **The elevation stack:** 132 → 131 → 130 → 129 → 128 → 127 → 126 → 125 → 124.
- Disarm the admin-scope switch before any of it, and roll back the binaries
  (newest first) before the scripts. Exception: 546 with a row in
  `plan_kept_links`, where the plans are reverted with the new programs first (its row above).

Two scripts under `docs/runbooks/` are not undos:
`060-pre-reconcile.sql` and `001-restore-missing-tables.sql` are legacy
pre-migrate steps (section 13).

## 13. Legacy one-time procedures

Nothing in this section applies to a database created by `epigraph-migrate`
from empty. Each subsection says which databases it is for.

### Databases tracked under a private repository's numbering (the 2026-05-05 reconcile)

**For:** a database whose `_sqlx_migrations` was tracking a private
repository's migration numbering (rows 1–98 and 100–106) before 2026-05-05.
The public repository numbers its files differently, starting at 001.
Running the public migrator against such a database would see "no public
migrations applied" and try to re-run `001_initial_schema.sql` against a
populated database, which fails.

`ops/reconcile_2026_05_05.sql` truncates `_sqlx_migrations` and re-inserts
rows 1–26 with the sha384 checksums of the public files. After that,
`epigraph-migrate` sees a clean tracking state and applies only the later
migrations.

1. `pg_dump -Fc "$DATABASE_URL" > epigraph_pre_reconcile_$(date -I).dump`
2. `psql "$DATABASE_URL" -f ops/reconcile_2026_05_05.sql`
3. Run `epigraph-migrate` (on the migration DSN). It applies everything after
   026.
4. Restart the API.

**If the reconcile goes wrong.** If a checksum mismatch surfaces on the next
`epigraph-migrate` run, restore the pre-reconcile dump before retrying:

1. Stop the API.
2. `pg_restore --clean --if-exists -d "$DATABASE_URL" epigraph_pre_reconcile_*.dump`
3. Compare `sha384sum migrations/NNN_*.sql` with the values recorded in
   `ops/reconcile_2026_05_05.sql`, before you retry step 2.
4. Start the API only once the tracking table is consistent.

The reconcile lives outside `migrations/`, under `ops/`, so that
`sqlx::migrate!("../../migrations")` does not pick it up. sqlx's filename
parser splits on `_` and treats every file in the migrations directory as a
candidate. A leading-underscore name like `_reconcile.sql` produces an empty
version string, which is a hard parse error, not a skip. Under `ops/`, the
embedded migrator never sees it, and it is run by hand exactly once.

### Databases provisioned outside the public migration series

**For:** a database whose schema was created by some other means (an
enterprise provisioning path, for example) and whose `_sqlx_migrations`
claims early migrations that never ran.

- `docs/runbooks/060-pre-reconcile.sql` brings such a database to the shape
  migration 060 expects, without losing the rows already in it. It must run
  between 059 and 060. Read its header.
- `docs/runbooks/001-restore-missing-tables.sql` creates, empty, the eight
  tables that `001_initial_schema.sql` defines but that such a database
  lacks. On such a database, `_sqlx_migrations` claims 001 was applied (its
  row was inserted by hand, with `execution_time = 0`), so sqlx never creates
  them, and later migrations then ALTER tables that do not exist. Run it
  immediately before `epigraph-migrate`, after `060-pre-reconcile.sql`.

A shared test database that was not migrated `001 → head` from empty cannot
be migrated forward in place either: 060 fails closed on its pre-060 tables.
Create a fresh `*_test` database instead (`CLAUDE.md`, "Test database").

### Before the router allowlist: every active client needs an `agent_id`

**For:** upgrading a database whose OAuth clients were issued before clients
received an agent identity at their first token. Measure first:

```sql
SELECT count(*) FILTER (WHERE agent_id IS NOT NULL)::float
       / NULLIF(count(*), 0)
FROM oauth_clients WHERE status = 'active';
```

It must read 1.0. `oauth_clients.agent_id` is what the JWT's `agent_id` claim
is copied from. A null `agent_id` is an immediate write outage on the primary
write path (`POST /api/v1/claims` and `POST /claims` answer 401
`invalid_token`), and every read route that takes a viewer refuses it too.
Below 1.0, back-fill first, or re-mint the affected clients through
`/oauth/token`. Find them in the logs by the event
`visibility.viewer.rejected{reason="no_agent_id", route, client_id}`: grep
for it (for example on `route=/api/v1/hypothesis`) for one retention window
before you roll, and re-mint whatever `client_id` appears.

### Upgrading across 074/075/076 (tenancy required)

**For:** a database below migration 074. These three migrations make tenancy
REQUIRED: they drop the column defaults, arm the triggers and validate the
constraints. **They do not ship in the same deploy step as the code.** This
is the largest single outage risk in the tenancy series.

1. Deploy the binaries that carry the patched `INSERT INTO claims` call
   sites, with 074/075/076 **not applied**.
2. Watch `epigraph_tenancy_undeclared_writes` (scraped from
   `EPIGRAPH_METRICS_ADDR`) **stay flat at zero for 24 hours across every
   tier-A table**.

   **Falsify the counter FIRST, before the 24 hours start.** Zero and unwired
   look identical on a dashboard. After 074 no test exercises the
   trigger→counter link any more: 074's `CREATE OR REPLACE` removes migration
   070 arm (a)'s counting limb, so the link only exists on a pre-074 database.
   That is exactly the database you are standing on at this step, and the
   only place it can still be demonstrated. On a canary, perform ONE
   deliberate undeclared insert as the application role, and confirm that the
   series increments and appears in the scrape. Then reset the observation
   window. A gate whose instrument was never proved live is not a gate.
3. Run `epigraph-tenancy-backfill verify` before step 4. Its exit code is
   the guard, and it prints the offending ids. Then run
   `REINDEX INDEX CONCURRENTLY idx_claims_world_owned` (migration 066's header
   requires it after the backfill; it is not an optimisation).
4. Apply 074, then 075, then 076, as **three separate steps**. 075 and 076
   are split so that `claims`'s `VALIDATE CONSTRAINT` scan does not hold
   `SHARE UPDATE EXCLUSIVE` for the sum of every other table's.

Skipping step 2 is the failure: older pods still run
`ClaimRepository::create` without the tenancy columns, and **every claim
write raises `23502` the instant 074 commits**.

074 is a **one-way door**. Its undo script is `docs/runbooks/074-undo.sql`;
read it before applying 074 to anything you cannot rebuild.

### Retiring the ownership table (084)

**For:** a database below migration 084 that still has `public.ownership`.

The read path does not consult `ownership`; the tenancy columns are the sole
source of truth. Migration 084 DROPS `public.ownership`. Its second
pre-flight refuses to run while any non-public row lacks a
`tenancy_transcription_log` entry. The release that ships 084 also retires
the backfill's transcription pass and the two `verify` checks that cleared
exactly that condition. That is safe only because the pre-flight proves the
condition is already met. So:

1. run `epigraph-tenancy-backfill run` to completion with a build that STILL
   HAS the transcription pass, before you deploy the binaries that ship 084;
2. confirm that `epigraph-tenancy-backfill verify` exits 0;
3. then apply 084.

If 084's pre-flight raises, do not work around it.
`refusing to DROP ownership: N non-public row(s) were never transcribed`
means those nodes' declarations never reached a visibility column, and
dropping them would silently widen the nodes.
`... N quarantined encryption_key_id row(s) are untriaged` means rows naming
an encryption key that no longer resolves. Both are operator action items.

084 is a **one-way door**, and `sqlx migrate revert` does not exist in this
tree. `docs/runbooks/084-undo.sql` recreates the EMPTY SHAPE only; read it
before applying 084 to anything you cannot rebuild.

With `ownership` gone, the routes that read or wrote it do not exist:
`GET /api/v1/ownership/:node_id`, `POST /api/v1/ownership`,
`PUT /api/v1/ownership/:node_id`, `GET /api/v1/agents/:id/owned-nodes`, and
the MCP tools `assign_ownership`, `update_partition` and `get_ownership`.
Callers get **404**, not 401. Tenancy is stamped at INSERT by migration 070's
inherit trigger and by 074's per-table `_require_tenancy` guards.

### `recall_events` rows written before self-scoping

**For:** a database with `recall_events` rows written before recall events
were self-scoped (section 7). Those rows carry `visibility = 'public'`, from
migration 062's column default and from `epigraph-tenancy-backfill`'s
`recall_events` pass. The read predicate's middle disjunct admits every one
of them to every authenticated reader, and no migration restamps them:

* the narrowing applies to rows written since, so the historical log stays
  instance-wide until it ages out;
* `prune_recall_events` (`RecallEventRepository::prune_older_than`,
  `RECALL_EVENTS_RETENTION_DAYS`, default 90) is what retires those rows, so **confirm that the retention prune is scheduled and
  running** rather than assuming it.

A one-off reconciliation (set `visibility = 'group'` where `agent_id IS NOT
NULL` and `owner_group_id` already names that agent's personal group) is
recorded as an outstanding operator decision in `docs/tenancy/progress.json`.
Do not improvise it against a live database without that entry's context.

## 14. Troubleshooting

| Symptom (exact text where the code emits one) | Cause and fix |
|---|---|
| `ERROR: MAINTENANCE_DATABASE_URL is set; a request-serving process never holds the maintenance DSN (operator decision D9). ...` | The API or an MCP unit has the maintenance DSN in its environment (an EnvironmentFile, `.env`, or an MCP client's env block). Remove it. |
| `FATAL: EPIGRAPH_JWT_SECRET is empty. ...` / `... is shorter than the minimum of 32 bytes` / `... is blank` / `... repeated ...` / `... is the committed dev literal; refusing to start in production` | Set a generated secret (`openssl rand -hex 32`), or `EPIGRAPH_JWT_SIGNING_KEY`. `EPIGRAPH_ALLOW_INSECURE_SECRET=1` is for development and CI only. |
| `FATAL: EPIGRAPH_JWT_SIGNING_KEY is not hex. ...` / `... is N bytes; an Ed25519 seed is 32 (64 hex characters)` | Fix the key: 64 hex characters. The opt-out does not skip this check. |
| `FATAL: HTTPS is misconfigured: ...` | The line names the variable and the fault. Repair the file or value, or unset both `EPIGRAPH_TLS_CERT` and `EPIGRAPH_TLS_KEY` for plain HTTP behind a proxy. |
| `failed to build providers registry: "providers.toml not found at ..."` | Create `providers.toml` (empty is valid) or set `EPIGRAPH_PROVIDERS_CONFIG`. The template is `providers.toml.example`. |
| `failed to build providers registry: "provider '...': auto_provision is enabled with no allowed_emails/allowed_domains ..."` | Populate the allowlists, or set `EPIGRAPH_ALLOW_ALL_IDENTITIES=true`. `EPIGRAPH_ENV` unset counts as production. |
| `failed to build providers registry: ... env var GOOGLE_CLIENT_ID not set` | A configured provider names environment variables that are unset. |
| `EPIGRAPH_RESOURCE_METADATA_URL is unusable; refusing to start` (API) | The value is empty, non-ASCII, contains a TAB, is not an absolute `http://` / `https://` URL, or cannot go in an HTTP header; the logged `error` names which. Fix the value, or unset it to use the default. |
| `EPIGRAPH_EXPLORER_BASE_URL is unusable; refusing to start: ...` (API) | The value is empty, non-ASCII, carries `user:password@`, a query or a fragment, is not an absolute `http://` / `https://` URL, or has no usable host or port (`http://:80`, `https://x:`); the message says which. Fix the value, or unset it: record addresses then offer JSON only. |
| `ERROR: --resource-metadata-url is set but empty ...` / `... contains non-ASCII bytes ...` / `... contains a TAB ...` / `... must be an absolute http(s) URL ...` / `... is not a valid HTTP header value ...` (MCP) | The same rules for `epigraph-mcp`. A set-but-empty `EPIGRAPH_RESOURCE_METADATA_URL` counts as set: unset it, or give an absolute ASCII `http(s)://` URL. |
| A passkey configuration error at boot (`ERROR: ...`), or `passkeys not configured (EPIGRAPH_WEBAUTHN_RP_ID / _ORIGIN unset): the enrollment ceremony answers 503` | Set both `EPIGRAPH_WEBAUTHN_RP_ID` and `EPIGRAPH_WEBAUTHN_ORIGIN`, or neither. |
| `FATAL: session GUCs do not survive between statements on one pooled connection. ...` | A transaction-mode pooler. Use a session-mode endpoint, or `EPIGRAPH_SESSION_GUC_MODE=transaction` (section 6). |
| `Failed to load entity_types registry cache` | The database is not migrated. Run `epigraph-migrate`. |
| `ERROR: refusing to serve: pgvector <v> is installed but 0.8.0 or newer is required ...` | Install pgvector 0.8.0 or newer on the PostgreSQL server, then `ALTER EXTENSION vector UPDATE;` in the database (Step 2), and restart. |
| ``ERROR: refusing to serve: the pgvector extension (`vector`) is not installed in this database ...`` | The server was pointed at an unmigrated database. Run `epigraph-migrate`. |
| `FATAL: the request pool is misconfigured: ...` | `EPIGRAPH_DB_MAX_CONNECTIONS` or `EPIGRAPH_DB_STATEMENT_TIMEOUT_MS` does not parse; the message names it (section 3). |
| `ERROR: EPIGRAPH_MCP_DB_STATEMENT_TIMEOUT_MS=... is not a whole number of milliseconds ...` | The MCP server's statement timeout does not parse (section 3). |
| `FATAL: serving is misconfigured: ...` | `EPIGRAPH_BIND_ADDR`, `EPIGRAPH_REQUEST_TIMEOUT_SECS`, `EPIGRAPH_SHUTDOWN_GRACE_SECS` or `EPIGRAPH_MAX_REQUEST_BYTES` does not parse; the message names it (section 3). |
| `ERROR: EPIGRAPH_MIGRATE_ON_BOOT is set and the migration database (MIGRATION_DATABASE_URL) cannot be reached: ...` | The migration DSN is wrong or its server is down. Fix it, or unset `EPIGRAPH_MIGRATE_ON_BOOT` and run `epigraph-migrate`. |
| `refusing to serve: tenancy triggers are not armed` | A require-tenancy trigger is missing or disabled. The database is not at head, or a trigger was disabled by hand. |
| `refusing to serve: RLS posture assertion failed` | The API acts as `epigraph_app` and a protected table is not FORCEd. Typically this is a partial FORCE after an older `079-undo.sql`, or a table migrated in without FORCE (see 173). |
| `operator binding NOT ENFORCED for the writer on this privileged DSN: ...`, then `ERROR: refusing to start: ...` | A request unit on a privileged DSN against an armed database. Point it at its own login in `epigraph_app` (step 4). |
| `ERROR: stopping: ...` from a running unit | The same, found by the periodic re-check (`EPIGRAPH_REQUEST_UNIT_RECHECK_SECS`) after the database was armed. |
| `operator binding is NOT ARMED on this database: ...` (WARN) | Expected until you arm (section 9). |
| `migration 122 (operator binding) is not applied to this database; claim writes through default declarations fail closed until it is` | Run `epigraph-migrate`. |
| `migrations: FAILED: REFUSING: the database has N applied migration version(s) this binary does not embed: ...` | A stale binary (section 4). Deploy the newer build, or `--allow-db-ahead` for a deliberate rollback. |
| `migrations: FAILED: migrations were applied, but pgvector <v> is installed but 0.8.0 or newer is required ...` | The migrations ran; the installed pgvector is too old for semantic search (`hnsw.iterative_scan`). Install a newer pgvector on the server and run `ALTER EXTENSION vector UPDATE` in the database, then re-run `epigraph-migrate`. |
| `migrations: FAILED: sqlx::migrate failed: while executing migration 231: error returned from database: 231 refuses: N session(s) are logged in as epigraph_app ...` | A service still logs in as `epigraph_app`. Nothing was changed. Move it to its own login (step 4), restart it, and re-run `epigraph-migrate` (section 11, 231). |
| `FATAL: role "epigraph_app" is not permitted to log in` | A service still uses an `epigraph_app` DSN after migration 231. Move it to its own login (step 4); to restore service first, `ALTER ROLE epigraph_app LOGIN;` as a superuser. |
| `migrations: FAILED: sqlx::migrate failed: ...` | Often an edited applied migration (a checksum mismatch), or a precondition `RAISE` (`55000` from the md5 preconditions, 074/075/084's pre-flights). Read the message, and the migration's header. |
| `epigraph-migrate` exits 0 and applies nothing, but your migration is missing | A stale binary from a shared target directory (section 4). |
| `Failed to bind the internal metrics listener; metrics will not be scrapeable. The API continues to serve.` | Another process holds `EPIGRAPH_METRICS_ADDR`. Give each instance its own. |
| `ERROR: drain_jobs: ...` | `drain_jobs` could not start: the maintenance DSN is unset, names another database, or does not satisfy `epigraph_bypass()`. |
| `42501 permission denied for function epigraph_live_memberships` | A login outside `epigraph_app` / `epigraph_maintenance` resolved a viewer. Use the maintenance login. |
| Elevated tokens read nothing extra | Expected before migration 132, on a unit without the recorder declaration, on a privileged DSN, behind a transaction-mode pooler, or with a DSN role switch (section 10). |
| The MCP server prints `Generated new agent keypair` | No declared identity. Set `--agent-key` / `EPIGRAPH_MCP_AGENT_KEY`, or the separate-signing-key pair. |
| MCP `embeddings disabled (no API key)` / `could not embed the query` | No `OPENAI_API_KEY` for the MCP server. Flat `recall` still works lexically. |
| A burst of 400s from `POST /api/v1/webhooks` | Look for `Refusing webhook registration: target host failed egress vetting`, and check the API host's resolver first (section 7). |

## Change log

Newest first. The 2026-11-04 entry describes this revision. The older
entries are rebuilt from `git log --follow docs/deploy.md`, grouped by the
change they belong to. Each group gives example commits, and where commits
reached `main` through a merge, the PR is given as "landed via #N".

- **2026-11-04, this revision** (PR #764): rewrote the runbook for an
  operator new to the project, checked against `main` at 5fcd75087. The
  per-PR changelog structure is replaced by current-behaviour sections,
  conditional upgrade notes and a legacy appendix. Procedures, census
  queries, lock plans and rollback orders are carried over.
  - **Added:**
    - a process and login inventory (section 1);
    - a from-scratch production install (section 2);
    - a configuration reference per binary (section 3);
    - agent identity, the attestor login and role-attached agents (161, 166,
      179, 180);
    - team groups (164, 165), `delete-frames`, `retire-link`, the client and
      DCR verbs, and an operator CLI index;
    - upgrade notes for migrations 141–194;
    - an undo-script index naming `149-`, `166-`, `169-`, `180-` and
      `194-undo.sql`, the case-fold pair, and the two legacy pre-migrate
      runbooks;
    - a troubleshooting table;
    - per scheduled job: the database variables it needs (`DATABASE_URL`
      and `MAINTENANCE_DATABASE_URL`), `embed_backfill`'s `OPENAI_API_KEY` /
      `--allow-mock`, and which jobs take an advisory lock;
    - the five operator verbs that need a superuser DSN, including
      `hide-evidence --apply`;
    - that `epigraph-migrate`'s fallback WARN shows only when `RUST_LOG`
      enables `warn`, the values each on/off switch accepts, and the readers of
      `EPIGRAPH_API`, `EPIGRAPH_API_URL` and `EPIGRAPH_TOKEN`.
  - **Corrected:**
    - the anonymous surface is 25 paths, not 13;
    - checkouts stamp five session settings, not three;
    - the API holds no job pool or maintenance pool;
    - the job statement timeout applies to `drain_jobs`;
    - the count of scripts with a hardcoded DSN ("twelve") is replaced by
      a grep that lists them;
    - the migrate marker example is head 194, and the gap list is complete;
    - reclassification is possible through `restrict-claims`;
    - 175's "only epigraph-api applies migrations" is restated for
      `epigraph-migrate`;
    - the cross-worktree rebuild no longer mixes `--bin` with whole-package
      builds.
  - **Removed:** host paths, unit and container names, and internal ruling,
    plan and backlog labels, from the body. The old section titles, some of
    which carry such labels, are quoted below only so readers can trace where
    each section went. Strings the code emits, the refusal codes, and
    the md5 and world-group schema constants are kept verbatim.
  - **Moved:** the 2026-05-05 reconcile, the pre-074 ordering, the 084
    ownership retirement and the `agent_id` precondition now sit in section 13
    as conditional procedures. The registration-only webhook check described
    with the router inversion (superseded by the egress guard) now lives only
    in this log.
  - **Where earlier sections went:**
    - "Database migrations" → section 4;
    - "Cross-worktree binary caching" → section 4, "Stale binaries from a
      shared target directory";
    - "If the reconcile goes wrong" and "Why the reconcile is needed" →
      section 13;
    - "PR-02" §1 (`bootstrap_clients`) and §2 (`EPIGRAPH_ENV`) → section 8;
    - "PR-03" §0 → section 13;
    - "PR-03" §1–§1e, the metrics listener, `EPIGRAPH_RESOURCE_METADATA_URL`,
      the Python helpers' tokens and `EPIGRAPH_REQUIRE_SIGNATURES` → section 7;
    - "PR-04" §1 and §1b → section 6;
    - §1c-bis (`MAINTENANCE_DATABASE_URL`) and §1c-ter (roles) → sections 1,
      2 and 5;
    - §1d (group deletion), §2 (no-transaction) and §3 (062 locks) →
      section 4;
    - §4 and "Deploy ordering for 074/075/076" → sections 4 and 13;
    - "`tenancy/fix-security-track`" §1a–§1d → section 7;
    - "Webhook egress guard" → section 7;
    - "Batch OA1" → section 8;
    - "Refresh scope (migration 140)" and "Refresh-grant hardening (migration
      174)" → section 8;
    - the operator binding, custodian, lineage, restrict-claims and
      `backfill_evidence_type` sections → section 9, with headings kept;
    - the elevation sections (124–132) → section 10, with headings kept.
- 2026-11-03 0614f36e3 (landed via #761): a `recompute_claim_belief
  --snapshot` wave file, with compare-and-swap restore.
- 2026-11-01..02 b90e5deef, 15f14dafd, eab65f5ac, 4c2618716, 21a358ce0
  (landed via #750):
  - OAuth client approval becomes a maintenance act (migration 188);
  - the `unmark_duplicate` CLI is named wherever an un-mark is refused;
  - a custodial supersede records a cascade deferral;
  - `epigraph_app` LOGIN is allowed once armed, and no migration may grant
    LOGIN.
- 2026-10-27 5e9c77085, c46a95add (landed via #727): migration 185's
  pre-deploy body check, and its undo placed before 153's.
- 2026-10-26 3ba0411a6, 216e07ff3, ed4c3b7c9, a0e231c74, d7320e7e5 (landed
  via #720): refresh-grant hardening (migration 174):
  - confidential clients authenticate on refresh;
  - a chain is bound to its connector app;
  - `invalid_scope` for stripped scopes;
  - the consented scopes are stored.
- 2026-10-23 61b9fecb2 (landed via #680): rewrote the migration-140 census
  and stated the revoke window.
- 2026-10-20 b24e0a21d, b6feed797, 1e0917810, 20d514f0d, 6c16320a4 (landed
  via #640): documented the `backfill_evidence_type` run, and that
  `decompose_claims --as-agent` needs no maintenance DSN.
- 2026-10-13 fe0c51a17 (#598), 7eaf6d526, 513195914 (landed via #603):
  documented `epigraph-operator restrict-claims`: its guards, audit,
  reversal, evidence-endpoint edges and table classification.
- 2026-10-12 ed7bdfcdc (landed via #590): `embed_backfill` also fills
  `workflows.goal_embedding`.
- 2026-10-12 0e643a406, b682dfbf1 (landed via #569): a lineage stays in its
  owner group (migration 153), with the census and the world-group check
  before arming.
- 2026-10-10 f5120fa69, 1d0618625, 47a8aa63a (landed via #560):
  `POST /api/v1/claims/batch` persists its claims, and the `group_id` advice
  for public items.
- 2026-10-09 4dfc8ee49 (landed via #554): the system-agent registry and its
  deploy order.
- 2026-10-01..05 (landed via #539; 44 commits, for example 1324a9751,
  c49a62563, ebf6ddfab, 17bf228dc, fb670a27b, d550e92b6, 94db1eabe,
  45f2598c5, 05d42233f, 482cedf81, 46623d7f0, 718fa0d7a, f9afcd02a,
  13a00e288, 3b246d31c, 3387413f4, ee84c4c7e):
  - the custodian role (123) and its undo;
  - request units refuse a privileged DSN on an armed database;
  - passkeys (124), elevation tickets and sessions (125), and the elevated
    viewer;
  - the elevated read arms (126) and the elevated-access log (127);
  - the admin-scope switch (128/129), read-only elevated tokens, and the
    admin-scope chokepoint;
  - MCP `sudo`/`unsudo`;
  - pending and confirmed admin acts (130/131), and the offline confirmation
    verifier;
  - opening elevation (132), and the stack's deploy, undo and arming order;
  - refresh scope (140).
- 2026-09-30..10-01 (landed via #525; 13 commits, for example c4c7570e3,
  bd49ccb55, 17309e6bb, 5381ec9dc, bf03682c8, 518e6f556):
  - the operator binding (migration 122) deploy order;
  - the explicit `--legacy-owner` decision;
  - `register-human-operator --client`;
  - the rollback of 122's functions.
- 2026-09-29 d26cdaa8c (landed via #524): `ADM02` on the MCP server-stamp
  borrow without a live client grant.
- 2026-09-28 (landed via #523; 8 commits, for example 4f322b0d1, 37dbdee98,
  42bf03de8, f973ec339, 6d47ad3dd):
  - the maintenance DSN becomes timer-and-CLI only;
  - `EPIGRAPH_DISABLE_JOBS` dropped;
  - own-claim authority for supersede and dedup, and the audited
    `grant-client-scope` / `revoke-client-scope`.
- 2026-09-26 20c7013de, 737d2242b, 6676234c5 (landed via #510): the webhook
  egress guard:
  - names are resolved, and every delivery is re-vetted and pinned;
  - it superseded the registration-only check, which judged IP literals and
    RFC 6761 loopback names at registration only, accepted any other name
    unresolved, and grandfathered stored rows.
- 2026-09-24..25 7bf77cfa0, a2795348f (landed via #505): the MCP maintenance
  tools gated on `claims:admin` and a maintenance DSN. Later replaced by the
  MOVED answer.
- 2026-09-24 c7064b090, fc515c3dd, 054fbbd01, b0b327387 (landed via #500):
  - the `epigraph-migrate` head report;
  - the db-ahead refusal and its opt-out;
  - the migration lock held across the checks.
- 2026-08-26..09-19 (landed via #485; 14 commits, for example 4f324088a,
  642909771, 8c70e5aff, 1e310bce3, 68b8a8b12, 9cf5389c3, f41d87303,
  3de44d566, 38f180aff, 40969da54, 80bae0a31, 61b2d7c40, 8c2220b1c): the
  multi-user tenancy rollout:
  - the group tables;
  - the router inversion to an anonymous allowlist;
  - tenancy columns and `ScopedPool`;
  - redaction removed;
  - a maintenance DSN for background writers;
  - tenancy required (074–076);
  - row-level security (077–079);
  - privatization plans;
  - ownership retired (084);
  - the security-track behaviour changes.
- 2026-05-28 71e92f52e (#204): the cross-worktree binary caching foot-gun and
  its pre-flight check.
- 2026-05-05 bdcf2048a, 39d1fd0a5, f9b05de97 (#80): the one-shot
  `_sqlx_migrations` reconcile runbook, the reconcile moved to `ops/`, and the
  migration immutability warning.

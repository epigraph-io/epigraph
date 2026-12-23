//! Canonical scope sets for the three first-class service roles.
//!
//! These are the single source of truth for:
//! - the `bootstrap_clients` CLI binary, which provisions
//!   `epigraph-admin`, `epigraph-ro`, and `epigraph-wo` on a fresh install;
//! - tests that assert role boundaries (admin ⊇ wo ⊇ ro);
//! - any future tooling that needs to mint or audit a service token.
//!
//! Roles:
//! - **admin**: superset of every scope, including admin-only scopes.
//! - **read-write** (`wo`): admin minus the admin-only scopes. Despite the
//!   `wo` name (held over from EpigraphV2), this role gets read+write — it
//!   just can't perform admin-gated operations like client management or
//!   deduplicating a claim it cannot write (its own claims it may supersede
//!   and dedup at `claims:write` since batch OA1).
//! - **read-only** (`ro`): every read scope, no writes, no admin.

/// The `claims:admin` scope, named once so a caller asking the check chokepoint
/// (`epigraph_auth::AuthContext::has_scope`) about it does not spell it again
/// (`epigraph-api/tests/admin_scope_literals.rs`).
pub const CLAIMS_ADMIN: &str = "claims:admin";

/// Scopes that gate admin-only operations. These are EXCLUDED from `wo` and
/// `ro`; included in `admin`.
///
/// `entity-types:write` gates `POST /api/v1/admin/entity-types` (the registry
/// registration endpoint). It is deliberately ADMIN-ONLY, NOT a generic write
/// scope: the registry threat model treats downstream read-write token holders
/// as adversarial (that is the whole reason for the `is_core` hijack guard and
/// the table denylist). Granting it to every `epigraph-wo` token via
/// `WRITE_SCOPES` would defeat least privilege — any ordinary write client
/// could register a non-core type pointing at a (denylisted, but still) new
/// table. Keeping it here means only `epigraph-admin` auto-gets it among the
/// three canonical roles; a dedicated registrar can still be minted with
/// exactly `["entity-types:write"]` (narrow, and distinct from
/// `clients:admin`/`claims:admin`).
///
/// `groups:admin` gates member management on an existing group — on
/// `POST /api/v1/groups/:id/members` and `DELETE .../members/:agent_id`, and
/// equally on `POST /api/v1/communities/:id/members` and
/// `DELETE /api/v1/communities/:id/members/:perspective_id`, because migration
/// 068 projects a community onto a `groups` row ID-preservingly and those two
/// routes write the same `group_memberships` row the `/groups/` pair does.
/// Enumerating only the `/groups/` spelling is what made the community route the
/// cheaper path to the same grant. It is admin-only among the three canonical
/// roles, but note it is NOT sufficient on
/// its own: those routes ALSO require live membership in the
/// target group — `role='admin'` for the `/groups/` pair
/// (`middleware/group_authz.rs`), and, for the community pair, the weaker "a
/// live member" rule `epigraph-db`'s `repos/community.rs` documents, because a
/// projected community group may have no admin to demand. Scope AND membership,
/// never OR, on all four.
///
/// `instance:admin` is deliberately listed here and granted by **no**
/// registration path: `/oauth/register` never hands it out (the DCR arm grants
/// [`PUBLIC_CLIENT_READ_SCOPES`], the agent arm grants nothing), and
/// `routes/agents.rs` grants [`AGENT_PROVISION_SCOPES`]. It reaches a token
/// only through `bootstrap_clients` minting `epigraph-admin`, or an operator
/// UPDATE. **Known third path:** the approval definer
/// `epigraph_oauth_client_approve` writes `granted_scopes` verbatim with no
/// validation against `allowed_scopes`. Since migration 188 only a maintenance
/// session may call it (`POST /api/v1/admin/clients/:id/approve` answers 501
/// MOVED), so a request-path `clients:admin` holder no longer can; a
/// maintenance session still can, which is not closed here.
///
/// # An operator may grant these to a HUMAN's own client (batch OA1)
///
/// No registration path grants any scope in this list to a human client. An
/// operator who decides that a particular human should hold one grants it with
/// `epigraph-operator grant-client-scope <client-id> <scope>` (and withdraws it
/// with `revoke-client-scope`): maintenance DSN only, scopes from THIS list
/// only, `client_type = 'human'` only (service and agent clients are refused;
/// `bootstrap_clients` and approval, `epigraph-operator approve-client`,
/// manage theirs), both
/// `allowed_scopes` and `granted_scopes` kept consistent for that scope,
/// idempotent, with a `--dry-run`, and one `security_events` row
/// (`oauth.client_scope_granted` / `oauth.client_scope_revoked`) naming who,
/// the client, the scope and both arrays before and after. That replaces a raw
/// `UPDATE oauth_clients`.
///
/// **A human's agents carry exactly that human's scopes.** Agents acting
/// through the human's OAuth client (a connector that mints and refreshes the
/// human's tokens) hold at most what that client is granted: the refresh grant
/// issues the refresh token's own (consented) scopes narrowed to
/// `oauth_clients.granted_scopes` as read at each refresh (migration 140). So
/// if the human has superuser access, so do their agents once a consent that
/// includes it has been given; a grant added later reaches them only after the
/// human re-authorizes, a revocation takes effect at the next refresh, and an
/// already-minted access token keeps the scope until it expires. (The one
/// audited exception: `epigraph-operator reprovision-write-scopes`, migration
/// 362, adds `edges:write` and `evidence:write`, never an admin-only scope, to
/// the live refresh chains that already consented to `claims:write`.)
///
/// Holding `claims:admin` is NOT needed to supersede or dedup a claim the
/// caller may write: since batch OA1 those two acts need `claims:write` plus
/// write authority over the claim (`admin` or `writer` membership in its owning
/// group; being its author is not enough; for a dedup, over the canonical too),
/// and `claims:admin` is the arm for any claim the caller can read
/// (`epigraph_auth::claim_act`). The caller's own stamp decides the write; only
/// a `claims:admin` caller on MCP may act on a claim it does not write, with
/// the MCP server agent's stamp.
pub const ADMIN_ONLY_SCOPES: &[&str] = &[
    "claims:admin",
    "clients:admin",
    "entity-types:write",
    "groups:admin",
    "instance:admin",
];

/// The scope an ELEVATED access token carries (elevation plan EL-5, operator
/// rulings D2/D5): minted ONLY by the token endpoint's elevate grant
/// (`urn:epigraph:grant:elevate`), after a passkey ceremony confirmed an
/// elevation ticket of a person holding a live elevating-role assignment, on
/// a token that expires with that elevation (at most 15 minutes) and has no
/// refresh token. That grant keeps only the client's [`READ_SCOPES`] (so
/// every [`ADMIN_ONLY_SCOPES`] entry and every write scope goes) and adds this
/// one: the standing admin scopes are what elevation replaces, and elevation
/// is sudo READ.
///
/// Deliberately NOT in [`ADMIN_ONLY_SCOPES`] and in no canonical role or
/// registration set. Nothing checks it yet: what an elevated request may do is
/// decided by the live elevation session the token names (`elv`), re-checked
/// by the database, not by this string. Every other grant strips it
/// (`epigraph_auth::JwtConfig::issue_access_token` drops it from any token
/// that names no elevation, and the token endpoint's grants leave it out of
/// their response), so a client whose `granted_scopes` holds it mints it
/// nowhere but the elevate grant.
pub const PLATFORM_ADMIN_SCOPE: &str = "platform:admin";

/// Scopes RETIRED from issuance (backlog 7b2e8e26, from the 8d5c8d50 scope
/// census): grantable once, but required by no route, middleware or MCP gate.
/// They are in no canonical role, no registration set, the delegated ceiling
/// or `scopes_supported`, and no grant mints them. Clients and tokens that
/// already carry one keep working: a HELD retired scope is ignored, and a
/// REQUESTED one is dropped from the request, so a refresh or exchange naming
/// one narrows it away instead of failing `invalid_scope`.
///
/// `epigraph-auth` spells the same list (`epigraph_auth::RETIRED_SCOPES`; it
/// does not depend on this crate) and owns the request and ceiling rules; a
/// test in `epigraph-api` pins the two equal.
pub const RETIRED_SCOPES: &[&str] = &[
    "claims:challenge",
    "claims:delete",
    "evidence:read",
    "ingest:write",
    "policy:challenge",
];

/// Read scopes. These are included in all three roles.
pub const READ_SCOPES: &[&str] = &[
    "claims:read",
    "edges:read",
    "agents:read",
    "groups:read",
    "audit:read",
    // Deprecated: the task routes were deleted (backlog a9ef44ac), so this and
    // `tasks:write` grant nothing. Kept so a token request naming them is not
    // refused.
    "tasks:read",
    "analysis:belief",
    "analysis:gaps",
    "analysis:hypothesis",
    "analysis:political",
    "analysis:propagation",
    "analysis:reasoning",
    "analysis:structural",
];

/// Write scopes. Included in `admin` and `wo`; excluded from `ro`.
pub const WRITE_SCOPES: &[&str] = &[
    "claims:write",
    "evidence:write",
    "evidence:submit",
    "edges:write",
    "agents:write",
    // Deprecated, grants nothing: see `tasks:read`.
    "tasks:write",
    "webhooks:write",
    // Gates POST /api/v1/groups. Any read-write principal may create a group;
    // it becomes that group's sole `role='admin'` member by construction
    // (`GroupRepository::create_with_admin`), which is why managing an EXISTING
    // group needs `groups:admin` plus membership rather than this scope.
    "groups:write",
];

/// The exact scope set a **public client** registered through
/// `POST /oauth/register` receives — both the RFC 7591 DCR path (claude.ai /
/// claude.com, bounded by the redirect-host allowlist in `oauth/register.rs`)
/// and the `client_type: "service"` `allowed_scopes` proposal.
///
/// This is a **strict subset** of [`READ_SCOPES`] and is deliberately NOT
/// `read_only_scopes()`: collapsing the two would hand `audit:read` and
/// `tasks:read` — the security-event log and a retired scope — to every client
/// that can complete a dynamic registration. `public_client_read_scopes_are_a_read_subset`
/// pins the subset relation; nothing pins equality, and nothing should.
pub const PUBLIC_CLIENT_READ_SCOPES: &[&str] = &[
    "claims:read",
    "edges:read",
    "agents:read",
    "groups:read",
    "analysis:belief",
    "analysis:propagation",
    "analysis:reasoning",
    "analysis:gaps",
    "analysis:structural",
    "analysis:hypothesis",
    "analysis:political",
];

/// The exact scope set an OAuth client provisioned alongside a new agent by
/// `POST /api/v1/agents` (`routes/agents.rs`) may hold: proposed as
/// `allowed_scopes` on an explicit `login: true` request, and granted only
/// when the caller holds `claims:admin` (backlog 2f87eb08; any other caller's
/// client is pending with none granted). Harvester-level:
/// read+write on claims, edges and evidence, plus `agents:read`.
///
/// A **strict subset** of `READ_SCOPES ∪ WRITE_SCOPES`, and not any canonical
/// union — in particular it carries no analysis scopes and no
/// `agents:write`, so a provisioned agent client cannot mint further agents.
/// It is also the set `/oauth/register`'s `client_type: "agent"` arm now
/// proposes as `allowed_scopes` while granting **none** of them: an admin must
/// approve before any become effective.
pub const AGENT_PROVISION_SCOPES: &[&str] = &[
    "claims:read",
    "claims:write",
    "edges:read",
    "edges:write",
    "evidence:write",
    "agents:read",
];

/// `epigraph-admin`: admin-superset.
pub fn admin_scopes() -> Vec<String> {
    READ_SCOPES
        .iter()
        .chain(WRITE_SCOPES.iter())
        .chain(ADMIN_ONLY_SCOPES.iter())
        .map(|s| (*s).to_string())
        .collect()
}

/// `epigraph-wo`: read+write, no admin.
pub fn read_write_scopes() -> Vec<String> {
    READ_SCOPES
        .iter()
        .chain(WRITE_SCOPES.iter())
        .map(|s| (*s).to_string())
        .collect()
}

/// `epigraph-ro`: read-only.
pub fn read_only_scopes() -> Vec<String> {
    READ_SCOPES.iter().map(|s| (*s).to_string()).collect()
}

/// Canonical client name → scope-set lookup. Used by `bootstrap_clients`.
pub const CANONICAL_CLIENT_NAMES: &[&str] = &["epigraph-admin", "epigraph-ro", "epigraph-wo"];

/// Whether `name` is one of [`CANONICAL_CLIENT_NAMES`], ignoring ASCII case and
/// surrounding whitespace.
///
/// Those names belong to the service clients `bootstrap_clients` provisions, so
/// no other path that creates an `oauth_clients` row stores one under them
/// (`POST /oauth/register`, external sign-in, `POST /api/v1/agents` with a
/// login).
#[must_use]
pub fn is_reserved_client_name(name: &str) -> bool {
    CANONICAL_CLIENT_NAMES
        .iter()
        .any(|c| c.eq_ignore_ascii_case(name.trim()))
}

/// Resolve a canonical client name to its scope set. Returns `None` for
/// unknown names.
pub fn scopes_for(name: &str) -> Option<Vec<String>> {
    match name {
        "epigraph-admin" => Some(admin_scopes()),
        "epigraph-ro" => Some(read_only_scopes()),
        "epigraph-wo" => Some(read_write_scopes()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn ro_subset_of_wo() {
        let ro: HashSet<String> = read_only_scopes().into_iter().collect();
        let wo: HashSet<String> = read_write_scopes().into_iter().collect();
        assert!(ro.is_subset(&wo), "ro must be subset of wo");
    }

    #[test]
    fn wo_subset_of_admin() {
        let wo: HashSet<String> = read_write_scopes().into_iter().collect();
        let admin: HashSet<String> = admin_scopes().into_iter().collect();
        assert!(wo.is_subset(&admin), "wo must be subset of admin");
    }

    #[test]
    fn wo_excludes_admin_only_scopes() {
        let wo: HashSet<String> = read_write_scopes().into_iter().collect();
        for s in ADMIN_ONLY_SCOPES {
            assert!(!wo.contains(*s), "wo must not include {s}");
        }
    }

    #[test]
    fn ro_excludes_writes() {
        let ro: HashSet<String> = read_only_scopes().into_iter().collect();
        for s in WRITE_SCOPES {
            assert!(!ro.contains(*s), "ro must not include write scope {s}");
        }
    }

    #[test]
    fn admin_includes_admin_only_scopes() {
        let admin: HashSet<String> = admin_scopes().into_iter().collect();
        for s in ADMIN_ONLY_SCOPES {
            assert!(admin.contains(*s), "admin must include {s}");
        }
    }

    #[test]
    fn scopes_for_resolves_canonical_names() {
        for name in CANONICAL_CLIENT_NAMES {
            assert!(scopes_for(name).is_some(), "{name} should resolve");
        }
        assert!(scopes_for("not-a-canonical-name").is_none());
    }

    #[test]
    fn entity_types_write_is_admin_only() {
        // Least privilege: entity-types:write must be admin-only. A generic
        // read-write (`wo`) token must NOT auto-receive it — the registry
        // threat model treats downstream write clients as adversarial.
        let ro: HashSet<String> = read_only_scopes().into_iter().collect();
        let wo: HashSet<String> = read_write_scopes().into_iter().collect();
        let admin: HashSet<String> = admin_scopes().into_iter().collect();

        assert!(
            !ro.contains("entity-types:write"),
            "ro must NOT include entity-types:write"
        );
        assert!(
            !wo.contains("entity-types:write"),
            "wo must NOT include entity-types:write (least privilege)"
        );
        assert!(
            admin.contains("entity-types:write"),
            "admin must include entity-types:write"
        );
    }

    #[test]
    fn webhooks_write_scope_role_membership() {
        let ro: HashSet<String> = read_only_scopes().into_iter().collect();
        let wo: HashSet<String> = read_write_scopes().into_iter().collect();
        let admin: HashSet<String> = admin_scopes().into_iter().collect();

        assert!(
            !ro.contains("webhooks:write"),
            "ro must NOT include webhooks:write"
        );
        assert!(
            wo.contains("webhooks:write"),
            "wo must include webhooks:write"
        );
        assert!(
            admin.contains("webhooks:write"),
            "admin must include webhooks:write"
        );
    }

    #[test]
    fn groups_scopes_role_membership() {
        let ro: HashSet<String> = read_only_scopes().into_iter().collect();
        let wo: HashSet<String> = read_write_scopes().into_iter().collect();
        let admin: HashSet<String> = admin_scopes().into_iter().collect();

        // ro: read only.
        assert!(ro.contains("groups:read"), "ro must include groups:read");
        assert!(
            !ro.contains("groups:write"),
            "ro must NOT include groups:write"
        );
        assert!(
            !ro.contains("groups:admin"),
            "ro must NOT include groups:admin"
        );

        // wo: adds write, still no admin.
        assert!(wo.contains("groups:read"), "wo must include groups:read");
        assert!(wo.contains("groups:write"), "wo must include groups:write");
        assert!(
            !wo.contains("groups:admin"),
            "wo must NOT include groups:admin"
        );

        // admin: all three.
        for s in ["groups:read", "groups:write", "groups:admin"] {
            assert!(admin.contains(s), "admin must include {s}");
        }
    }

    #[test]
    fn instance_admin_is_in_no_grantable_set() {
        // `instance:admin` reaches a token only via bootstrap_clients or an
        // operator UPDATE. No registration or auto-provision path may propose
        // or grant it.
        assert!(
            !PUBLIC_CLIENT_READ_SCOPES.contains(&"instance:admin"),
            "a dynamically registered public client must never receive instance:admin"
        );
        assert!(
            !AGENT_PROVISION_SCOPES.contains(&"instance:admin"),
            "an auto-provisioned agent client must never receive instance:admin"
        );
        // And it is admin-only among the canonical roles.
        let wo: HashSet<String> = read_write_scopes().into_iter().collect();
        let admin: HashSet<String> = admin_scopes().into_iter().collect();
        assert!(!wo.contains("instance:admin"), "wo must NOT include it");
        assert!(admin.contains("instance:admin"), "admin must include it");
    }

    #[test]
    fn public_client_read_scopes_are_a_read_subset() {
        let read: HashSet<&str> = READ_SCOPES.iter().copied().collect();
        for s in PUBLIC_CLIENT_READ_SCOPES {
            assert!(
                read.contains(s),
                "PUBLIC_CLIENT_READ_SCOPES entry {s} is not a read scope"
            );
        }
        // STRICT subset: it must not equal READ_SCOPES. Equality would mean a
        // future refactor could replace it with `read_only_scopes()` and hand
        // audit:read + tasks:read to every DCR client.
        assert!(
            PUBLIC_CLIENT_READ_SCOPES.len() < READ_SCOPES.len(),
            "PUBLIC_CLIENT_READ_SCOPES must be a STRICT subset of READ_SCOPES"
        );
        for s in ["audit:read", "tasks:read"] {
            assert!(
                !PUBLIC_CLIENT_READ_SCOPES.contains(&s),
                "a dynamically registered public client must never receive {s}"
            );
        }
    }

    #[test]
    fn agent_provision_scopes_are_a_readwrite_subset() {
        let rw: HashSet<String> = read_write_scopes().into_iter().collect();
        for s in AGENT_PROVISION_SCOPES {
            assert!(
                rw.contains(*s),
                "AGENT_PROVISION_SCOPES entry {s} is not in READ_SCOPES ∪ WRITE_SCOPES"
            );
        }
        assert!(
            AGENT_PROVISION_SCOPES.len() < rw.len(),
            "AGENT_PROVISION_SCOPES must be a STRICT subset of read_write_scopes()"
        );
        // Least privilege: an auto-provisioned agent cannot mint further agents
        // and holds no admin scope.
        for s in ["agents:write", "claims:admin", "groups:admin"] {
            assert!(
                !AGENT_PROVISION_SCOPES.contains(&s),
                "AGENT_PROVISION_SCOPES must NOT include {s}"
            );
        }
    }

    /// No retired scope is in a canonical role, a registration set or the
    /// admin-only set: none is handed out any more (backlog 7b2e8e26).
    #[test]
    fn no_retired_scope_is_issued() {
        for (name, set) in [
            ("READ_SCOPES", READ_SCOPES),
            ("WRITE_SCOPES", WRITE_SCOPES),
            ("ADMIN_ONLY_SCOPES", ADMIN_ONLY_SCOPES),
            ("PUBLIC_CLIENT_READ_SCOPES", PUBLIC_CLIENT_READ_SCOPES),
            ("AGENT_PROVISION_SCOPES", AGENT_PROVISION_SCOPES),
        ] {
            for s in set {
                assert!(!RETIRED_SCOPES.contains(s), "{name} still issues {s}");
            }
        }
        for name in CANONICAL_CLIENT_NAMES {
            let scopes = scopes_for(name).expect("canonical");
            for s in &scopes {
                assert!(!RETIRED_SCOPES.contains(&s.as_str()), "{name} gets {s}");
            }
        }
        assert!(!RETIRED_SCOPES.contains(&PLATFORM_ADMIN_SCOPE));
    }
}

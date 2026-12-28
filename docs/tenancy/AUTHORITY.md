# The authority model in force

The CURRENT authority model in one place, readable without replaying the
migrations (backlog 8e22cd53). It describes; it does not decide. The source of
truth is `docs/tenancy/authority-snapshot.txt` (generated from a database
migrated from empty, pinned by
`crates/epigraph-db/tests/authority_snapshot.rs`); section headings name the
snapshot rows each summarises by their first field. History and reasoning are
in `docs/tenancy.md`. Written against the snapshot at `4ea9de5ea`
(migrations through 389; the counts re-measured through 545).

## 1. Database roles (`role |`, `member |`)

No role the migrations create is a superuser or has `BYPASSRLS`. Row security
is ON and FORCED on 81 tables (`table |` rows, `force_rls=true`), so a
privileged role's reach comes from policy ARMS (section 3), not an attribute.

| Role | What it is for |
|---|---|
| the migrating login (`<migrator>`) | Provisioned by the deployment, not by a migration. Owns most tables and the invoker helpers. |
| `epigraph_app` | The application DSN (`epigraph-api`, `epigraph-mcp`). Meets every policy, including the elevation arms (section 6). |
| `epigraph_maintenance` | The maintenance DSN (`epigraph-operator`, migrations' privileged verbs). Owns 407 of the 413 SECURITY DEFINER functions. |
| `epigraph_seed` | Test and seeding harnesses only. An explicit member (a superuser alone does not count, migration 216) may insert an undeclared row, which the require-tenancy triggers then stamp into the seed group instead of refusing; `epigraph_session_is_seed()` is the check. |
| `epigraph_identity_attestor` | The host's agent-identity registrar (161). Its one privilege is EXECUTE on `epigraph_register_agent_identity`. |
| `epigraph_bba_guard_owner` | Owns only `epigraph_mf_guard_grant`, `epigraph_mf_guard_consume` and `epigraph_mf_purge_granted` (251), so no maintenance login can forge the retracted-BBA purge ledger. |
| `epigraph_operator_link_retirer` | Owns only `epigraph_retire_operator_link` (257), so a link is retired through the audited verb alone. A member of `epigraph_maintenance`. |
| `epigraph_frame_purger` | Owns only `epigraph_custodial_delete_frames` (410) and alone holds DELETE on `frames` beside the application role, so the maintenance DSN deletes a frame only for a named live `role:platform-custodian`, with a `platform.frames_deleted` audit row. A member of `epigraph_maintenance`. |
| (not database roles) | Group membership roles (admin, writer, reader in `group_memberships`) and platform roles (`role:platform-custodian`, `role:auditor` in `platform_roles`, held through `role_assignments`) are rows. |

## 2. Who the session is: the stamped settings

`ScopedPool` (`crates/epigraph-db/src/pool.rs`) stamps five session settings
from a `Viewer` on every scoped connection or transaction:
`epigraph.principal_id`, `epigraph.group_ids`, `epigraph.writable_group_ids`,
`epigraph.elevation_id` and `epigraph.family_id`. The policies read the first
three through three invoker helpers that return whatever is set:
`epigraph_principal_id()`, `epigraph_session_groups()` and
`epigraph_writable_groups()`.

* `Viewer::resolve` builds the sets from the principal's live
  `group_memberships` rows (admin or writer rows are also writable), plus,
  for reading only, the teams an operated agent's live human reads (234).
* A team an agent writes only through its live human (`epigraph_writable_teams`
  answering `via = 'operator'`) is added to both sets for that one write's
  transaction by `Viewer::with_team_write_grant` (206).
* Any session may set these settings (`docs/tenancy.md`, "The same reasoning
  applies to the three TENANCY GUCs"); no code path sets them from request
  input. So definers that answer ABOUT an agent answer only for the stamped
  principal or a maintenance session:
  `epigraph_live_memberships` (236; also a superuser session),
  `epigraph_writable_teams` and `epigraph_readable_teams` (346, which also
  answer the agent's live operator), `epigraph_is_instance_admin` (361).

## 3. The two privileged arms (`function |`, `policy |`)

* `epigraph_bypass()`: the SESSION login is a member of `epigraph_maintenance`
  (a maintenance DSN, for the whole session).
* `epigraph_definer_bypass()`: the CURRENT user is a member of it, true only
  while a maintenance-owned SECURITY DEFINER runs, whatever login called it.

Every tenancy policy starts with these two arms; for example `claims_tenancy` reads
`epigraph_bypass() OR epigraph_definer_bypass() OR visibility = 'public' OR owner_group_id = ANY
(epigraph_session_groups())`, and its WITH CHECK replaces the last two terms with
`epigraph_writable_groups()`. The exceptions: the per-table elevation arms (section 6); 14 policies
that admit a maintenance SESSION only, not even a definer an application session calls (registry
writes: `role_assignments_maintenance_insert`, `role_assignments_maintenance_update`,
`platform_roles_maintenance_insert`, `privatization_audit_append`, ...; two reads of named event
types: `security_events_seal_themes_read`, 445, and `security_events_widening_repair_read`, 514);
the world-readable catalogues (`agents_identity`, `platform_roles_read`); and the caller-only
`submit_idempotency_records_read`, `submit_idempotency_records_insert`, `workflow_runs_read`, `workflow_runs_insert`.
`epigraph_lockdown_privileged()` and `epigraph_session_is_privileged_writer()` widen the same idea
to a superuser or a `BYPASSRLS` login for the triggers that must also recognise one.

## 4. Which definers bypass row security, and why

A maintenance-owned SECURITY DEFINER runs with `epigraph_definer_bypass()` true, so inside it every
policy admits every row. That is deliberate: each is a narrow verb that makes its own check on the
stamped principal before it acts (`epigraph_accept_group_invitation`, `epigraph_publicize_claims`,
`epigraph_team_group_add_member`, `epigraph_share_claims_with_team`, `epigraph_team_authority`), a
trigger that must see rows the session cannot (`epigraph_propagate_tenancy`,
`epigraph_edges_tenancy`, `epigraph_cascade_delete_node_edges`, `auto_create_factor_from_edge` and
its mint `epigraph_mint_edge_factor`, shared with `epigraph_mint_factors_on_candidate_commit`), or a
registry guard and its audit writer. What keeps that safe, all visible in the snapshot:

* no SECURITY DEFINER is executable by PUBLIC (`public_execute=false` on every definer row); each
  is granted by name (`grant | function |`), and pins its search path (`config=`), pg_temp last;
* the 6 definers NOT owned by `epigraph_maintenance` are the three purge ledger functions, the link
  retirer and the frame purger (section 1), out of every maintenance login's reach, and
  `epigraph_prune_telemetry_events` (migrating login), which refuses all but a maintenance session.

Refusal codes: a definer raises (42501 or its own SQLSTATE) unless the refusal must be audited: a
raise rolls the audit row back. `epigraph_team_authority` (431) RETURNS `('refused', NULL)`, a 403
from the API; `epigraph_confirm_elevation` and `epigraph_confirm_admin_act` also return refusals.

## 5. Write authority on claims (`trigger | claims |`, `policy | claims |`)

A claim INSERT passes every one of these; none widens another.

1. Row security: `claims_tenancy`'s WITH CHECK requires the owner group in
   `epigraph_writable_groups()`. `claims_delete_owner` (RESTRICTIVE) makes a
   DELETE owner-scoped (115).
2. `claims_require_tenancy` (`epigraph_claims_require_tenancy`): a successor
   (`supersedes`, then the step lineage, checked first) takes from its
   predecessor only the tenancy columns it leaves NULL (a declared group is
   kept) and may not be public over a group-private predecessor; otherwise an
   undeclared row is refused unless the session is a seed member (section 1).
3. `claims_require_tenancy_then_operator_binding`
   (`epigraph_claims_require_operator_binding`), once the database is armed
   (`epigraph_operator_binding_armed()`): the author must be bound
   (`epigraph_require_bound_author`: a registered human in `human_operators`,
   or an agent with a live `operator_links` row to one), a stamped writer that
   is not the author must be bound too (`epigraph_require_bound_writer`), and
   the writer must write the owner group (`epigraph_require_writer_scope`,
   through `epigraph_operator_writes_group`); `OPL01` / `OPL02`, full rule and
   supersede exceptions in `docs/tenancy.md`, "Operator binding".
4. `claims_agent_scope_claim_door` (`epigraph_agent_scope_row_door`, 370):
   an agent's declared scopes in `agent_scopes`, enforced through
   `epigraph_require_agent_scope` only when `agent_scope_arming` is armed.
   Installed disarmed; it can only narrow.
5. `role_agent_write_check` (`epigraph_role_agent_write_check`, 166): an
   agent with a live attachment in `role_agents` writes only while its own
   human holds the role (`ROL01`), checked on the acting (stamped) agent only (434 dropped the row arm; README 434).

`claims_block_widening` refuses a group-to-public widening without `epigraph.allow_declassify`.
`epigraph_candidate_state_guard` (417): a stamped principal decides a candidate once (`CND04`).
Edges take their endpoints' tenancy (`edges_tenancy`); between public ends, a workflow-end (413) or claim -> claim (482, `LNK01`)
edge is its SOURCE end's group's, an evidence-end one its writer's. 544: a link locks its ends, once it sees them (`edges_ends_exist`), and a change of their audience waits (`zz_waits_for_links`); 545: a take-back meets the links of its claims' experiments, results and analyses again (`epigraph_meet_links_of_followers`);
the application role never makes a private edge public (`TEN11`) nor states one without its group (`TEN12`). 435: `epigraph_add_plan_member` (482: `_plan_claim_link`, `epigraph_remove_plan_step_link`) needs an owner-group writer, `epigraph_retire_plan_members` an admin.

## 6. Instance admin, the custodian role, and elevation

**The predicate in force.** `epigraph_is_instance_admin(agent)` is true when
the agent holds `role:platform-custodian` now (`epigraph_holds_role`, over
`role_assignments`), asked by a maintenance session (any transaction), or
for the stamped principal in a READ COMMITTED or read-only transaction (361).
Holders are registered humans, never agents (`CUS01`). `instance_admins` is
frozen (`epigraph_instance_admins_frozen`). The role confers NO write
authority on an application session: `epigraph_operator_scope_exempt()` is
`epigraph_bypass()` alone. Assignments are written only on a maintenance DSN
(`epigraph_grant_role`, `epigraph_end_role_assignment`), guarded by
`epigraph_role_assignments_guard_insert` and `_guard_update`, and audited as
`platform.` rows of `security_events` (`epigraph_role_assignments_audit`),
read by a custodian or auditor through `epigraph_platform_audit`.

**Standing admin reads.** "Admin" switches on `epigraph_admin_scopes_armed()`
(set by the maintenance-only `epigraph_set_admin_scope_enforcement`): unarmed,
`epigraph_is_instance_admin` of the stamped principal; armed, only
`epigraph_is_elevated()` (129). `security_events_read` admits an admin to
every row but a seal's touched-theme record (445) and the claims a widening
act's repair names (514); `privatization_plans_read`, `privatization_plan_items_read` and
`privatization_audit_read` admit an admin only of the plan's target group
(`epigraph_is_group_admin`), waived for an audit row with no entity.
`events` and `learning_events` (538) name no owner: a row is read with the records it names
(`events_read`, `learning_events_read`). `events_session_kind`, which elevation does not widen,
keeps a `tool.invoked` row for its actor and an `edge.*` row while its edge exists.

**Elevation (125-132).** `epigraph_is_elevated()` is true only when `epigraph.elevation_id` names a
live `elevation_sessions` row of this principal on this token family AND the connection declares
the access recorder (`epigraph.access_recorder = on`). Liveness
(`epigraph_elevation_session_is_live`) is re-checked on every statement: not ended, not expired,
the elevating assignment still the live one (`epigraph_live_elevating_assignment`), the family live
(`epigraph_family_of_person_is_live`), the confirming passkey in `person_authenticators` not
revoked, and never on a privileged login. The path is `epigraph_create_elevation_ticket`,
`epigraph_set_elevation_ticket_challenge`, `epigraph_confirm_elevation` (the passkey ceremony; it
opens the session) and `epigraph_redeem_elevation_ticket` (the token exchange);
`epigraph_end_elevation` and the `epigraph_end_elevations_on_*` triggers end it. Elevation is READ
only: it opens a PERMISSIVE `<table>_elevated_read` for `epigraph_app` on 28 tables
(`claims_elevated_read`, ...), and RESTRICTIVE `_no_insert`, `_no_update` and `_no_delete` arms
refuse an elevated write on 45 tables (`claims_elevated_no_insert`, ...). The 3 tables with the
read arm and no write arms, `events`, `privatization_audit` and `security_events`, need none:
`epigraph_app` holds only INSERT and SELECT there, and their append policies (`events_insert`,
every session; `privatization_audit_append`, maintenance only; `security_events_append`, the
caller's own or unattributed rows) do not consult elevation. Every elevated response is recorded by
`epigraph_record_elevated_access` in `elevated_access`, read by the subject group's admins through
`elevated_access_subject_read` (`epigraph_admin_group_ids()`).

**Pending admin acts (130).** Once a custodian holds a live passkey, a
custodial write (`role.grant`, `role.end`, `claim.custodial_supersede`,
`passkey.register`) needs a confirmed act, or is refused `ELV10`. The elevated
person proposes it (`epigraph_propose_admin_act`, refused `ELV07` unless
elevated; a `pending_admin_acts` row with canonical args from
`epigraph_admin_act_args` and their digest from `epigraph_admin_act_digest`),
confirms it with a passkey (`epigraph_set_admin_act_challenge`,
`epigraph_confirm_admin_act`), and the maintenance CLI executes it with
`--act`; the write's own guard consumes it in the same transaction
(`epigraph_consume_admin_act`, `ELV08` / `ELV09`) and records the act
(`epigraph_record_custodial_act`). Before any passkey exists a custodial write
is a bootstrap act, audited `confirmation = 'none'`. Limits (a forged
confirmation is detectable, not prevented): `docs/tenancy.md`, "Elevation".

## Keeping this file true

A migration that changes an authority object regenerates the snapshot in the
same pull request (`scripts/authority_snapshot.sh` on a fresh database
migrated from empty) and updates this file if a rule stated here changes.
`.github/scripts/tests/test_authority_doc.py` fails on a named object or a
stated count the snapshot disagrees with, not on a stale rule's wording.

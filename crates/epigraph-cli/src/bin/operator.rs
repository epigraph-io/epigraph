//! `epigraph-operator` — the audited operator verbs, run by hand on the
//! maintenance connection.
//!
//! Its standing subcommands, by kind (flags under "Usage" below and `--help`):
//!
//! * roles and elevation: `grant-role`, `end-role-assignment`,
//!   `list-role-assignments`, `restore-role-successor`, `end-elevation`,
//!   `list-elevations`, `verify-confirmations`, `arm-admin-scopes`,
//!   `disarm-admin-scopes`;
//! * passkeys: `passkey-enroll`, `list-passkeys`, `revoke-passkey`;
//! * groups and roles: `create-group`, `define-group-role`, `bind-group-role`,
//!   `end-group-role-binding`, `role-attach`, `role-detach`, `group-roster`,
//!   `group-member`, `set-default-group`;
//! * operators, identity links and clients: `register-human-operator`,
//!   `revoke-human-operator`, `register-system-agent`, `link`, `retire-link`,
//!   `arm-operator-binding`, `approve-client`, `suspend-client`,
//!   `revoke-client`, `allow-author-binding-client`,
//!   `revoke-author-binding-client`, `register-team-authority-reader`,
//!   `revoke-team-authority-reader`, `grant-client-scope`,
//!   `revoke-client-scope`, `grant-authority-scope`,
//!   `revoke-authority-scope`, `list-dcr-clients`, `sweep-dcr-clients`,
//!   `reprovision-write-scopes`, `reown-oauth-clients` and `retype-agents`
//!   (each with its `--reverse`);
//! * prompt history, set once with no reverse: `backfill-snapshot-groups`;
//! * custody, ownership and restriction: `custodial-supersede`,
//!   `reown-claims`, `reown-linked`, `restrict-claims`, `regroup-claims`,
//!   `reown-workflows`, `hide-evidence`, `set-workflow-submitter`,
//!   `delete-frames`, `privatization`, and `reown-reverse`, which reverses
//!   their manifests;
//! * belief configuration: `frame-belief-profile set`;
//! * belief-cache repair, undone by `restore_belief_cache --from <wave file>`:
//!   `clear-belief-cache`;
//! * repairs with a reverse verb or an audited record:
//!   `backfill-ingest-markers` / `reverse-ingest-markers`,
//!   `backfill-evidence-edges` / `reverse-evidence-edges`,
//!   `reown-workflow-edges` / `reverse-workflow-edges`,
//!   `retract-reciprocal-edges` / `reverse-reciprocal-edges`,
//!   `retire-repeated-edges` / `reverse-repeated-edges`,
//!   `split-paper` / `reverse-split-paper`,
//!   `merge-papers` / `reverse-merge-papers`, `paper-correct`,
//!   `merge-authors` (reversed by `epigraph_revert_agent_merge`),
//!   `scope-authors` / `reverse-scope-authors`,
//!   `factor-audit` / `factor-audit-reverse`,
//!   `link-legacy-authors`, `link-retired`;
//! * a licence repair with no reverse (the source is read again):
//!   `strip-evidence-passages`, checked by `verify-evidence-strip`;
//! * dedup repairs: `legacy-dedup-residue` / `reverse-legacy-dedup-residue`
//!   (a conversion is reversed by `unmark_duplicate`),
//!   `reconcile-hash-agent-duplicates`;
//! * report-only screens: `hallucination-screen orphans|snowballs|contradictions`,
//!   `list-split-plans`, `retirement-drift`;
//! * declared agent scopes: `agent-scopes list|grant|revoke|handover|seed|reverse`.
//!
//! History: the binary began as the operator ownership backfill that
//! migration 107 left out of scope (`link-retired`, `reown-claims` and
//! `reown-reverse`). Those verbs stay for later re-owns; the crate README
//! classifies the binary `admin`.
//!
//! See `epigraph_cli::operator` for what each subcommand does and why. This
//! file is argument parsing and exit codes only.
//!
//! Every subcommand is a DRY RUN unless `--apply` is given (the two scope
//! commands take exactly one of `--dry-run` / `--apply`, and refuse neither),
//! and every subcommand connects on `EPIGRAPH_OPERATOR_MAINTENANCE_DSN` alone
//! and refuses a session user that is not a member of `epigraph_maintenance`.
//!
//! Exit codes: 0 success; 1 refused or failed before writing (for
//! `hide-evidence --apply`, also an invariant violation, rolled back); 2 a
//! batch violated an invariant and was rolled back (under `--apply` the run
//! stops there); 3 `link-retired` refused at least one id, `link` left the
//! agent without a LIVE link (its link is retired, or its membership revoked),
//! or `reown-reverse` HELD at least one claim or hidden row (it is not fully
//! restored), or `regroup-claims --apply` held a listed claim or moved a count
//! other than `--confirm-count` (the list is not fully regrouped).
//! `restrict-claims`, `reown-claims` and `reown-linked` exit 3 under `--apply`
//! when they held a claim or left an eligible one unmoved (a `--max-batches`
//! stop included): the list is not fully done, though the claims moved are
//! committed and recorded. Their dry run exits 0 and prints what it holds.
//! `reverse-ingest-markers`, `reverse-retirement-types`,
//! `reverse-evidence-edges`, `reverse-reciprocal-edges`,
//! `reverse-repeated-edges`, `reverse-merge-papers` and
//! `reverse-scope-authors` exit 3, dry run or not,
//! when a recorded row was held, kept or no longer matched. A row an earlier reversal of the same manifest
//! put back no longer matches either, so a repeated reversal exits 3.
//! `retire-repeated-edges --apply` exits 3 when a listed edge was left in force.
//! `scope-authors --apply` and `reverse-scope-authors` also exit 3 when an edge
//! joins a node of the run to a row outside the group (an ingest in flight).
//! `arm-operator-binding --apply` exits 1 when the census of unbound
//! recent writers refused it. `verify-confirmations` exits 2 when at least one
//! stored confirmation does not verify (each is recorded).
//! `verify-evidence-strip` exits 3 when a recorded row does not verify or a
//! row is left to strip.
//! `allow-author-binding-client` exits 3 when the allowance is recorded but
//! does not bind (ALLOWED-BUT-INEFFECTIVE); `revoke-author-binding-client`
//! exits 1 when no allowance row names the client (NOT-ALLOWED: nothing to
//! revoke, usually a mistyped id). `revoke-team-authority-reader` exits 1 when
//! no registration names the client (NOT-REGISTERED); a registration already
//! revoked exits 0. `delete-frames` exits 3 when it refused at
//! least one listed frame (nothing is written then, even under `--apply`).
//! `group-member remove` exits 1 when the agent is not a live member
//! (NOT-A-MEMBER: nothing to revoke, usually a mistyped id).
//! `retire-link` exits 1 when the agent has no operator link (NO-LINK: nothing
//! to retire, usually a mistyped id); a link already retired exits 0.
//! `reprovision-write-scopes --reverse` exits 3 when it held at least one
//! client or chain (changed since the run) or a client no longer exists.
//! `reown-oauth-clients` and `backfill-snapshot-groups` exit 3 when they refused
//! a listed line (nothing is written then, even under `--apply`), and
//! `reown-oauth-clients --reverse` when it held a client. `retype-agents` exits 3
//! when it refused a listed agent (nothing is written) or its `--reverse` held one.
//! `set-default-group` exits 1 when `--operator` is not a registered live
//! human operator, or the definer refused an agent (REFUSED: not the
//! operator's live-linked agent, or a team the agent may not write); nothing
//! is changed for any listed agent then.
//! `legacy-dedup-residue --apply` and `reconcile-hash-agent-duplicates --apply`
//! exit 2 when a batch failed or a pair's act or cascade failed (earlier
//! batches and pairs stand); `reverse-legacy-dedup-residue` exits 3 when it
//! held at least one claim (changed or sealed since the strip; not fully
//! restored).
//! `merge-papers` exits 1 when its dry run reports a REFUSED line (the pair may
//! not be merged; nothing is written).
//! `clear-belief-cache` exits 3 when a listed claim was missing or held
//! (`held_not_vacuous`, `held_open_world`): the list is not fully cleared,
//! though under `--apply` the claims it did clear are committed and recorded.
//!
//! Usage:
//!     epigraph-operator link-retired --agents-file retired.txt --operator <uuid> \
//!         [--attest-shared-signer <uuid,...>] [--apply]
//!     epigraph-operator reown-claims --claims-file claims.txt --operator <uuid> \
//!         --derived follow-claim --manifest-out reown-1.jsonl [--apply]
//!     epigraph-operator reown-reverse --manifest reown-2.jsonl --manifest reown-1.jsonl \
//!         [--allow-truncated-tail] [--apply]
//!     epigraph-operator hide-evidence --claims-file claims.txt --operator <uuid> \
//!         --hide-evidence-type testimony [--hide-evidence-label L] [--hide-evidence-ids f] \
//!         [--apply --confirm-hide N --manifest-out hide-1.jsonl [--reason TEXT]]
//!     epigraph-operator reown-reverse --manifest hide-1.jsonl [--apply]
//!     epigraph-operator restrict-claims --claims-file claims.txt --target-group <uuid> \
//!         --operator <uuid> --manifest-out restrict-1.jsonl [--allow-non-world-owner] \
//!         [--max-batches N] [--apply --confirm-count N --ruling TEXT --reason TEXT \
//!         [--accept-unenforced]]
//!     epigraph-operator reown-reverse --manifest restrict-1.jsonl [--apply]
//!     epigraph-operator regroup-claims --claims-file claims.txt --source-group <uuid> \
//!         --target-group <uuid> --operator <uuid> --manifest-out regroup-1.jsonl \
//!         [--refuse-irreversible] [--apply --confirm-count N --ruling TEXT --reason TEXT]
//!     epigraph-operator reown-reverse --manifest regroup-1.jsonl [--apply]
//!     epigraph-operator reown-workflows --canonical-names-file lineages.txt \
//!         --target-group <team-uuid> --operator <uuid> [--from-group <uuid>] \
//!         [--visibility keep|group] [--from-visibility public|group] \
//!         --manifest-out reown-wf-1.jsonl [--apply --confirm-count N --ruling TEXT \
//!         --reason TEXT]
//!     epigraph-operator reown-workflows --lineage NAME --expect-target-head <workflow-uuid> \
//!         --target-group <uuid> --operator <uuid> [--from-group <uuid>] --visibility group \
//!         --manifest-out reown-wf-2.jsonl [--apply --confirm-count N --ruling TEXT \
//!         --reason TEXT]
//!     epigraph-operator reown-reverse --manifest reown-wf-1.jsonl [--apply]
//!     epigraph-operator reown-seed claims --operator <uuid> --manifest-out seed-claims-1.jsonl \
//!         [--carry-non-public-for claims.txt] [--apply --confirm-count N --ruling TEXT \
//!         --reason TEXT]
//!     epigraph-operator reown-seed workflows --target-group <uuid> --operator <uuid> \
//!         --manifest-out seed-wf-1.jsonl [--apply --confirm-count N --ruling TEXT --reason TEXT]
//!         (claims first: the workflows act refuses while a plan claim is seed-owned)
//!     epigraph-operator reown-reverse --manifest seed-claims-1.jsonl [--apply]
//!     epigraph-operator set-workflow-submitter (--ids-file F | --canonical-names-file F | \
//!         --without-submitter) --submitter <agent> --operator <uuid> [--force-reassign] \
//!         [--apply --confirm-count N --manifest-out wf-sub-1.jsonl --ruling TEXT --reason TEXT]
//!     epigraph-operator set-workflow-submitter --reverse wf-sub-1.jsonl --operator <uuid> \
//!         [--apply --reason TEXT]
//!     epigraph-operator backfill-ingest-markers [--attestation-signer <uuid>]... \
//!         [--ingest-signer <uuid>]... [--written-before RFC3339] [--no-creation-records] \
//!         [--batch-size N] [--max-batches N] [--apply --written-before RFC3339 --confirm-count N \
//!          --manifest-out backfill-1.jsonl --ruling TEXT --reason TEXT]
//!     epigraph-operator reverse-ingest-markers --manifest backfill-1.jsonl [--apply]
//!     epigraph-operator backfill-evidence-edges [--batch-size N] [--max-batches N] \
//!         [--apply --confirm-count N --manifest-out ev-edges-1.jsonl --reason TEXT]
//!     epigraph-operator reverse-evidence-edges --manifest ev-edges-1.jsonl [--apply]
//!     epigraph-operator author-orcid-report [--limit N]
//!     epigraph-operator legacy-dedup-residue [--sample N] [--sample-p1 N] [--limit N] \
//!         [--batch-size N] [--apply --confirm-count N --manifest-out ldr-strip-1.jsonl \
//!          --reason TEXT]
//!     epigraph-operator legacy-dedup-residue --convert-exact [--acting-agent <uuid>] \
//!         [--limit N] [--apply --confirm-count N --manifest-out ldr-p1-1.jsonl --reason TEXT]
//!     epigraph-operator reverse-legacy-dedup-residue --manifest ldr-strip-1.jsonl [--apply]
//!     epigraph-operator reconcile-hash-agent-duplicates [--hold-cross-group] [--limit N] \
//!         [--sample N] [--apply --acting-agent <uuid> --confirm-count N \
//!          --manifest-out rhad-1.jsonl --reason TEXT]
//!     epigraph-operator reown-workflow-edges --operator <uuid> [--apply --confirm-count N \
//!         --manifest-out wf-edges-1.jsonl --ruling TEXT --reason TEXT]
//!     epigraph-operator reverse-workflow-edges --manifest wf-edges-1.jsonl --operator <uuid> \
//!         [--apply --reason TEXT]
//!     epigraph-operator register-system-agent --role legacy-ingest --create-agent \
//!         --reason TEXT [--apply]
//!     epigraph-operator register-human-operator --agent <uuid> --client <uuid> --reason TEXT [--apply]
//!     epigraph-operator revoke-human-operator --agent <uuid> --reason TEXT [--apply]
//!     epigraph-operator link --operator <uuid> (--agent <uuid> | --agent-model M \
//!         --agent-system-prompt-hash H) [--apply]
//!     epigraph-operator retire-link --agent <uuid> --reason TEXT [--revoke-membership] [--apply]
//!     epigraph-operator restore-role-successor --role role:K --root <uuid> --successor <uuid> \
//!         [--valid-to <RFC3339>] --reason TEXT [--apply]
//!     epigraph-operator arm-operator-binding [--recent-days 14] [--allow-unbound-writers] [--apply]
//!     epigraph-operator link-legacy-authors --operator <uuid> [--exclude-agents-file F] \
//!         [--quiet-days 30 | --no-quiet-window] [--apply]
//!     epigraph-operator reown-linked --operator <uuid> --legacy-owner operator|platform \
//!         --manifest-out reown-linked-1.jsonl [--apply]
//!     epigraph-operator arm-admin-scopes --reason TEXT [--apply]
//!     epigraph-operator disarm-admin-scopes --reason TEXT [--apply]
//!     epigraph-operator grant-client-scope <client-id> <scope> (--dry-run | --apply) [--reason TEXT]
//!     epigraph-operator grant-role --role role:platform-custodian --holder <uuid> \
//!         (--valid-to <RFC3339> | --open-ended) [--valid-from <RFC3339>] \
//!         [--granted-by <uuid>] --reason TEXT [--act <uuid>] [--apply]
//!     epigraph-operator end-role-assignment --assignment <uuid> --reason TEXT [--act <uuid>] \
//!         [--apply]
//!     epigraph-operator list-role-assignments [--role R] [--include-ended]
//!     epigraph-operator custodial-supersede --claim <uuid> (--content TEXT | --content-file F) \
//!         --truth <0..1> --assignment <uuid> --actor <uuid> --reason TEXT [--allow-owned] \
//!         [--act <uuid>] [--apply]
//!     epigraph-operator revoke-client-scope <client-id> <scope> (--dry-run | --apply) [--reason TEXT]
//!     epigraph-operator grant-authority-scope --client <uuid> --scope groups:authority \
//!         --reason TEXT [--apply]
//!     epigraph-operator revoke-authority-scope --client <uuid> --scope groups:authority \
//!         --reason TEXT [--apply]
//!     epigraph-operator passkey-enroll --person <uuid> --reason TEXT [--label TEXT] \
//!         [--act <uuid>] [--apply]
//!     epigraph-operator list-passkeys [--person <uuid>] [--include-revoked]
//!     epigraph-operator revoke-passkey --id <uuid> --reason TEXT [--compromised] [--apply]
//!     epigraph-operator end-elevation (--session <uuid> | --person <uuid>) --reason TEXT [--apply]
//!     epigraph-operator list-elevations [--person <uuid>] [--live]
//!     epigraph-operator verify-confirmations [--since <RFC3339>] [--json]
//!     epigraph-operator allow-author-binding-client --client <uuid> --operator <uuid> \
//!         --reason TEXT [--revoke-foreign-writes] [--apply]
//!     epigraph-operator revoke-author-binding-client --client <uuid> --reason TEXT [--apply]
//!     epigraph-operator register-team-authority-reader --client <uuid> --reason TEXT [--apply]
//!     epigraph-operator revoke-team-authority-reader --client <uuid> --reason TEXT [--apply]
//!     epigraph-operator withdraw-claims --claims-file claims.txt --operator <uuid> \
//!         [--apply --confirm-count N --manifest-out withdraw-1.json --ruling TEXT --reason TEXT]
//!     epigraph-operator withdraw-claims-reverse --manifest withdraw-1.json --operator <uuid> \
//!         [--apply --reason TEXT]
//!     epigraph-operator delete-frames --ids-file frames.txt [--companion-claims-file claims.txt] \
//!         --reason TEXT [--apply --confirm-delete N --actor <custodian uuid>]
//!     epigraph-operator create-group --kind team --name NAME --admin <uuid> --reason TEXT [--apply]
//!     epigraph-operator define-group-role --key role:K --description TEXT --group <uuid> \
//!         --member-role reader|writer [--include-agents | --agent-mode MODE] --reason TEXT \
//!         [--apply]
//!     epigraph-operator bind-group-role --role role:K --group <uuid> --member-role reader|writer \
//!         [--include-agents | --agent-mode MODE] --reason TEXT [--apply]
//!         (MODE: holder_only | registered_agents | attached_agents)
//!     epigraph-operator end-group-role-binding --binding <uuid> --reason TEXT [--apply]
//!     epigraph-operator group-roster --group <uuid> [--at <RFC3339>]
//!         (MEMBER: derived by a role binding; DIRECT: a row of the group's own roster)
//!     epigraph-operator role-attach --role role:K --agent <uuid> [--valid-from <RFC3339>] \
//!         [--valid-to <RFC3339>] --reason TEXT [--apply]
//!         (COPY: a succession copy the attach writes; MEMBERSHIP GAINED|LOST|KEPT)
//!     epigraph-operator role-detach --role role:K --agent <uuid> --reason TEXT [--apply]
//!         (DETACHED: a row the detach ends; MEMBERSHIP GAINED|LOST|KEPT)
//!     epigraph-operator group-member add --group <uuid> --agent <uuid> --role reader|writer|admin \
//!         --reason TEXT [--apply]
//!         (a verb-made team group; or, --role writer only, the personal group of the operator
//!          an allowlisted agent is bound to: migration 235)
//!     epigraph-operator group-member set-role --group <uuid> --agent <uuid> \
//!         --role reader|writer|admin --reason TEXT [--apply]
//!     epigraph-operator group-member remove --group <uuid> --agent <uuid> --reason TEXT [--apply]
//!     epigraph-operator sweep-dcr-clients [--older-than-hours 24] [--reason TEXT] [--apply]
//!     epigraph-operator list-dcr-clients [--older-than-hours 24]
//!     epigraph-operator reprovision-write-scopes --reason TEXT \
//!         [--apply --confirm-count N --manifest-out rws-1.jsonl]
//!     epigraph-operator reprovision-write-scopes --reverse --manifest rws-1.jsonl --reason TEXT \
//!         [--apply]
//!     epigraph-operator reown-oauth-clients --clients-file clients.txt --owner <uuid> \
//!         --reason TEXT [--apply --confirm-count N --confirm-plan D \
//!         --manifest-out owners-1.jsonl]
//!     epigraph-operator reown-oauth-clients --reverse --manifest owners-1.jsonl --reason TEXT \
//!         [--apply]
//!     epigraph-operator retype-agents --agents-file agents.txt --to llm|software_agent \
//!         --reason TEXT [--apply --confirm-count N --confirm-plan D \
//!         --manifest-out types-1.jsonl]
//!     epigraph-operator retype-agents --reverse --manifest types-1.jsonl --reason TEXT [--apply]
//!     epigraph-operator backfill-snapshot-groups --list snapshots.tsv --reason TEXT \
//!         [--allow-group-mismatch] [--allow-unreadable] \
//!         [--apply --confirm-count N --confirm-plan D --manifest-out snapshots-1.jsonl]
//!     epigraph-operator approve-client (--client <uuid> | --client-id <string>) \
//!         --scope S [--scope S ...] [--approved-by <uuid>] [--owner <uuid>] --reason TEXT [--apply]
//!         (--owner is required for an agent client and refused otherwise: migration 348)
//!     epigraph-operator suspend-client --client <uuid> --reason TEXT [--apply]
//!     epigraph-operator revoke-client --client <uuid> --reason TEXT [--apply]
//!     epigraph-operator set-default-group --operator <uuid> --agent <uuid> [--agent <uuid> ...] \
//!         (--group <uuid> | --private | --clear) [--apply]
//!     epigraph-operator factor-audit --class B,D,E [--class C1,C2,C3] --operator <uuid> \
//!         --manifest-out audit-dry.jsonl [--sample N]
//!     epigraph-operator factor-audit --class ... --operator <uuid> --manifest-out audit-1.jsonl \
//!         --apply --reviewed audit-dry.jsonl --ruling TEXT --reason TEXT
//!     epigraph-operator factor-audit-reverse --manifest audit-1.jsonl --operator <uuid> \
//!         --reason TEXT [--apply]
//!     epigraph-operator privatization abort --plan <uuid> --actor <uuid> --assignment <uuid> \
//!         --reason TEXT [--apply]
//!     epigraph-operator privatization revert --plan <uuid> --actor <uuid> --assignment <uuid> \
//!         --reason TEXT [--apply --plan-digest b3:<hex>]
//!     epigraph-operator privatization purge-sealed-centroids --reason TEXT [--apply]
//!     epigraph-operator privatization clear-sealed-map-rows --reason TEXT [--apply]
//!     epigraph-operator agent-scopes list --agent <uuid> [--include-revoked]
//!     epigraph-operator agent-scopes grant --agent <uuid> --group <uuid> --class C [--class C ...] \
//!         --reason TEXT [--valid-from <RFC3339>] [--valid-to <RFC3339>] \
//!         [--role-attachment <uuid>] [--apply --manifest-out ags-1.jsonl]
//!     epigraph-operator agent-scopes revoke --scope <uuid> [--scope <uuid> ...] --reason TEXT \
//!         [--apply --manifest-out ags-2.jsonl]
//!     epigraph-operator agent-scopes handover --from-attachment <uuid> --to-attachment <uuid> \
//!         --reason TEXT [--apply --manifest-out ags-3.jsonl]
//!     epigraph-operator agent-scopes seed --from-memberships --reason TEXT \
//!         [--apply --confirm-count N --manifest-out ags-seed-1.jsonl]
//!     epigraph-operator agent-scopes reverse --manifest ags-1.jsonl --reason TEXT \
//!         [--apply --manifest-out ags-1-undo.jsonl]
//!         (exit 3: a line was HELD, changed since the run, or MISSING)
//!     epigraph-operator hallucination-screen orphans --viewer <agent-uuid> [--run-date YYYY-MM-DD]
//!     epigraph-operator hallucination-screen snowballs --viewer <agent-uuid> [--run-date YYYY-MM-DD]
//!     epigraph-operator hallucination-screen contradictions --viewer <agent-uuid> [--run-date YYYY-MM-DD]
//!     epigraph-operator merge-papers --duplicate <uuid> --canonical <uuid> \
//!         [--apply --confirm-count N --manifest-out merge-1.jsonl --reason CODE]
//!         (CODE: see merge_papers::REASONS)
//!     epigraph-operator reverse-merge-papers --manifest merge-1.jsonl [--apply]
//!     epigraph-operator merge-authors --canonical <uuid> --duplicate <uuid> --reason CODE \
//!         [--apply]   (CODE: see merge_authors::REASONS)
//!     epigraph-operator scope-authors --group <uuid> [--limit N] \
//!         [--apply --confirm-count N --confirm-digest HEX --manifest-out authors-1.jsonl \
//!          --reason TEXT]
//!     epigraph-operator reverse-scope-authors --manifest authors-1.jsonl [--apply]
//!     epigraph-operator paper-correct --paper <uuid> [--doi DOI] [--title TEXT] [--journal TEXT] \
//!         --reason TEXT [--apply]
//!     epigraph-operator clear-belief-cache --claims claims.txt [--expect-vacuous] \
//!         [--allow-open-world-loss] \
//!         [--apply --confirm-count N --wave-out clear-1.jsonl [--wave NAME]]
//!     restore_belief_cache --from clear-1.jsonl [--dry-run]   (its undo)
//!     epigraph-operator frame-belief-profile set --frame <uuid> (--json TEXT | --file F) \
//!         --reason TEXT [--apply --confirm-count N]
//!         (exit 1: REFUSED when the write did not queue the recompute of every claim folded
//!          on the frame, migration 404; nothing is written)

use clap::{Parser, Subcommand};
use epigraph_cli::operator::agent_scopes;
use epigraph_cli::operator::{
    self, admin_scopes, approve_client, arm, author_orcid_report, authority_scope,
    backfill_markers, bind, binding_client, clear_belief_cache, client_scope, client_status,
    confirmations, custodian, dcr_sweep, default_group, delete_frames, document_factors,
    document_factors_apply, elevation, evidence_edges, evidence_strip, factor_audit,
    frame_belief_profile, group_role, hallucination_screen, hash_agent_duplicates, hide, human,
    legacy, legacy_dedup_residue, link, merge_authors, merge_papers, paper_correct, passkey,
    privatization, reciprocal_edges, regroup, reown, reown_linked, reown_seed, reown_workflows,
    repeated_edges, restrict, retire_link, retirement_drift, reverse, role_agent, role_restore,
    scope_authors, split_paper, split_plans, system_agent, team_authority_reader, team_group,
    type_retirements, withdraw_claims, workflow_edges, workflow_submitter, write_scopes,
};
use epigraph_cli::operator::{backfill_snapshot_groups, reown_oauth_clients, retype_agents};
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Parser)]
#[command(
    name = "epigraph-operator",
    about = "Audited operator verbs: roles and elevation, passkeys, groups, identity \
             links and operator binding, OAuth clients and their admin-only scopes, and \
             custody, re-own, restriction and their reversals"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Grant a platform role (migration 123) to a REGISTERED HUMAN for an
    /// explicit window. Agents never hold a role (CUS01).
    ///
    /// Which variant applies is decided by the database's state, so measure
    /// first (`list-role-assignments --role role:platform-custodian`, and
    /// `list-passkeys --person <grantor>`):
    ///
    /// * no live custodian: the BOOTSTRAP grant, with no --granted-by
    ///   (giving one fails CUS03, the grantor holds no live custodian
    ///   assignment);
    /// * a live custodian exists: --granted-by <a live custodian> is required
    ///   (CUS03 without it);
    /// * the grantor holds a live passkey (migration 130): also --act <a
    ///   CONFIRMED role.grant act with exactly these flags> (ELV10 without
    ///   it).
    GrantRole {
        /// A catalog role: `role:platform-custodian`, `role:auditor`, or one
        /// `define-group-role` added (migration 165).
        #[arg(long)]
        role: String,
        /// The human's own agent id (a registered human operator).
        #[arg(long)]
        holder: Uuid,
        /// When the assignment starts (RFC 3339; default now; never in the past).
        #[arg(long)]
        valid_from: Option<chrono::DateTime<chrono::Utc>>,
        /// When the assignment ends (RFC 3339). Exactly one of this and
        /// --open-ended.
        #[arg(long)]
        valid_to: Option<chrono::DateTime<chrono::Utc>>,
        /// Grant with no end: it is ended only by end-role-assignment.
        #[arg(long)]
        open_ended: bool,
        /// The granting custodian's agent id (required once any live custodian
        /// exists; omitted only for the bootstrap grant).
        #[arg(long)]
        granted_by: Option<Uuid>,
        /// Recorded on the assignment and in its audit row.
        #[arg(long)]
        reason: String,
        /// A CONFIRMED `role.grant` admin act (migration 130) whose args are
        /// exactly these flags, proposed by --granted-by. Required once the
        /// grantor holds a passkey (ELV10 otherwise).
        #[arg(long)]
        act: Option<Uuid>,
        /// Commit. Without it, the grant, its audit row and its projection roll back.
        #[arg(long)]
        apply: bool,
    },
    /// End a role assignment now (its revoke stamp; an ended assignment is final).
    EndRoleAssignment {
        /// The assignment id (list-role-assignments).
        #[arg(long)]
        assignment: Uuid,
        /// Recorded on the assignment and in its audit row.
        #[arg(long)]
        reason: String,
        /// A CONFIRMED `role.end` admin act (migration 130) for this
        /// assignment and this reason. Required while any live custodian holds
        /// a passkey (ELV10 otherwise).
        #[arg(long)]
        act: Option<Uuid>,
        /// Commit. Without it, the end and its audit row roll back.
        #[arg(long)]
        apply: bool,
    },
    /// Revise a platform-corpus claim as the custodian: the supersede act,
    /// its cascade deferral (the edge migration and the belief cascade run
    /// from it in replay_deferred_cascades) and a `platform.custodial_act`
    /// audit row naming the assignment, in ONE transaction on the maintenance
    /// DSN (migration 123).
    /// World-owned claims only unless --allow-owned. Exit 2: the act did not
    /// leave what it must, rolled back.
    CustodialSupersede {
        /// The current claim to revise.
        #[arg(long)]
        claim: Uuid,
        /// The revised text.
        #[arg(long, conflicts_with = "content_file")]
        content: Option<String>,
        /// A file holding the revised text.
        #[arg(long)]
        content_file: Option<PathBuf>,
        /// The successor's truth value, in [0, 1].
        #[arg(long)]
        truth: f64,
        /// The actor's live role:platform-custodian assignment.
        #[arg(long)]
        assignment: Uuid,
        /// The custodian (a registered human) on whose authority this runs.
        #[arg(long)]
        actor: Uuid,
        /// Recorded on the supersedes edge and in the audit row.
        #[arg(long)]
        reason: String,
        /// Admit a claim the world group does not own.
        #[arg(long)]
        allow_owned: bool,
        /// A CONFIRMED `claim.custodial_supersede` admin act (migration 130)
        /// whose args are exactly these flags (the content's SHA-256, the
        /// truth to six places), proposed by --actor. Required once the actor
        /// holds a passkey (ELV10 otherwise).
        #[arg(long)]
        act: Option<Uuid>,
        /// Commit. Without it, the act and its audit row roll back.
        #[arg(long)]
        apply: bool,
    },
    /// Open a passkey ENROLLMENT TICKET (migration 124) for a REGISTERED
    /// HUMAN, live for 15 minutes, and print its ceremony path
    /// (`/elevate/enroll/<id>`, under the deployment's public base URL). The
    /// human completes it on the device that holds the authenticator. Agents
    /// never hold a passkey (ELV01).
    PasskeyEnroll {
        /// The human's own agent id (a registered human operator).
        #[arg(long)]
        person: Uuid,
        /// Recorded on the ticket and in its audit row.
        #[arg(long)]
        reason: String,
        /// A name for the passkey (e.g. the device), copied onto it.
        #[arg(long)]
        label: Option<String>,
        /// A CONFIRMED `passkey.register` admin act (migration 130) of this
        /// person, whose args are exactly these flags. Required for a LATER
        /// passkey (ELV10 otherwise).
        #[arg(long)]
        act: Option<Uuid>,
        /// Commit. Without it, the ticket and its audit row roll back.
        #[arg(long)]
        apply: bool,
    },
    /// List passkeys (live ones unless --include-revoked).
    ListPasskeys {
        /// Only this human's passkeys.
        #[arg(long)]
        person: Option<Uuid>,
        /// Include revoked passkeys.
        #[arg(long)]
        include_revoked: bool,
    },
    /// Revoke a passkey now (break-glass; audited; a revoked passkey is final).
    /// By default a LOST device: the passkey and the unattested passkeys it
    /// anchored. With --compromised, also every passkey enrolled through it.
    RevokePasskey {
        /// The passkey id (list-passkeys).
        #[arg(long)]
        id: Uuid,
        /// Recorded on the passkey and in its audit row.
        #[arg(long)]
        reason: String,
        /// The device may have been used by someone else (stolen, not lost):
        /// also revoke every passkey whose anchor lineage passes through this
        /// one (enrolled on an act it, or one of them, confirmed), attested
        /// ones included, and end their elevations. Audited `mode =
        /// compromised`. Works on an already revoked passkey too.
        #[arg(long)]
        compromised: bool,
        /// Commit. Without it, the revoke and its audit row roll back.
        #[arg(long)]
        apply: bool,
    },
    /// End live elevation sessions now: one by id, or every un-ended session
    /// of a person (any person's; each audited `platform.elevation_ended` with
    /// the reason, ended_by = this maintenance login).
    #[command(group(clap::ArgGroup::new("target").required(true).args(["session", "person"])))]
    EndElevation {
        /// The elevation session id (`list-elevations`; the `elv` claim).
        #[arg(long)]
        session: Option<Uuid>,
        /// End every un-ended session of this person instead.
        #[arg(long)]
        person: Option<Uuid>,
        /// Why. Recorded in each end's audit row (`operator_reason`).
        #[arg(long)]
        reason: String,
        /// Commit. Without it, the end and its audit rows roll back.
        #[arg(long)]
        apply: bool,
    },
    /// List elevation sessions, newest first (all of them unless --live).
    ListElevations {
        /// Only this person's sessions.
        #[arg(long)]
        person: Option<Uuid>,
        /// Only un-ended, unexpired sessions (the row's own columns; the
        /// per-statement liveness re-checks are not evaluated here).
        #[arg(long)]
        live: bool,
    },
    /// Re-verify every stored passkey confirmation (elevation tickets and
    /// admin acts) offline, against the passkey's public key and the relying
    /// party in EPIGRAPH_WEBAUTHN_RP_ID / EPIGRAPH_WEBAUTHN_ORIGIN (the values
    /// the ceremonies ran under). Each confirmation that does not verify is
    /// printed and recorded once as `platform.confirmation_unverified`; exit 2
    /// when there is any.
    VerifyConfirmations {
        /// Only confirmations asserted at or after this instant (RFC 3339).
        #[arg(long)]
        since: Option<chrono::DateTime<chrono::Utc>>,
        /// Print the report as one JSON object instead of lines.
        #[arg(long)]
        json: bool,
    },
    /// List role assignments (un-ended ones unless --include-ended).
    ListRoleAssignments {
        /// Only this role.
        #[arg(long)]
        role: Option<String>,
        /// Include ended assignments.
        #[arg(long)]
        include_ended: bool,
    },
    /// Create a KEYLESS team group (migration 164) whose admin is a registered
    /// human operator. Audited. Refused when an active team group already has
    /// the name (case and surrounding space ignored).
    CreateGroup {
        /// The group kind. Only `team` is created here.
        #[arg(long)]
        kind: String,
        /// The group's display name.
        #[arg(long)]
        name: String,
        /// The admin Person: a registered human operator's agent id.
        #[arg(long)]
        admin: Uuid,
        /// Recorded in the audit row.
        #[arg(long)]
        reason: String,
        /// Commit. Without it, the group, its admin row and its audit row roll back.
        #[arg(long)]
        apply: bool,
    },
    /// Define a NON-ELEVATING catalog role and bind it to a group (migration
    /// 165): every registered human holding a live assignment of the role
    /// (`grant-role`) is then a member of the group, and with
    /// --include-agents every agent registered to such a human. Computed, never
    /// written: it lapses at the assignment's end. Audited.
    DefineGroupRole {
        /// The new role key, `role:<lowercase-key>`; refused if the catalog
        /// already holds it (bind it with bind-group-role instead).
        #[arg(long)]
        key: String,
        /// The catalog row's description.
        #[arg(long)]
        description: String,
        /// The group whose membership follows the role (not personal, world or seed).
        #[arg(long)]
        group: Uuid,
        /// `reader` or `writer` (a role never confers admin).
        #[arg(long)]
        member_role: String,
        /// Also make every agent registered to a holder (an acting live link
        /// or a live client allowance) a member (= `--agent-mode
        /// registered_agents`).
        #[arg(long)]
        include_agents: bool,
        /// Which agents the binding admits besides the holder (migration
        /// 179): `holder_only`, `registered_agents`, or `attached_agents`
        /// (only agents attached to the role, `role_agents`, whose own human
        /// holds it). One choice with --include-agents.
        #[arg(long, conflicts_with = "include_agents")]
        agent_mode: Option<String>,
        /// Recorded on the binding and in its audit row.
        #[arg(long)]
        reason: String,
        /// Commit. Without it, the role, its binding and the audit row roll back.
        #[arg(long)]
        apply: bool,
    },
    /// Bind an EXISTING non-elevating catalog role to a group (migration 165).
    /// A role that elevates or reads the audit trail is refused (GRB01).
    BindGroupRole {
        /// The catalog role key.
        #[arg(long)]
        role: String,
        /// The group whose membership follows the role.
        #[arg(long)]
        group: Uuid,
        /// `reader` or `writer`.
        #[arg(long)]
        member_role: String,
        /// Also make every agent registered to a holder a member (= `--agent-mode
        /// registered_agents`).
        #[arg(long)]
        include_agents: bool,
        /// `holder_only`, `registered_agents` or `attached_agents` (migration
        /// 179; see define-group-role). One choice with --include-agents.
        #[arg(long, conflicts_with = "include_agents")]
        agent_mode: Option<String>,
        /// Recorded on the binding and in its audit row.
        #[arg(long)]
        reason: String,
        /// Commit. Without it, the binding and its audit row roll back.
        #[arg(long)]
        apply: bool,
    },
    /// End a role binding now (migration 165): its members lapse at their
    /// next resolution. Final; a new binding is a new row. Audited.
    EndGroupRoleBinding {
        /// The binding id (as define-group-role / bind-group-role printed it).
        #[arg(long)]
        binding: Uuid,
        /// Recorded on the binding and in its audit row.
        #[arg(long)]
        reason: String,
        /// Commit. Without it, the end and its audit row roll back.
        #[arg(long)]
        apply: bool,
    },
    /// Attach an agent identity to a platform role (migration 166's
    /// `role_agents`, through `epigraph_attach_agent_to_role`). The attach
    /// restricts the agent (it writes nothing while its human does not hold
    /// the role) and, where the role is bound in `attached_agents` mode
    /// (migration 179), admits it to the group. It also attaches every
    /// registered successor of the identity (the lineage follow, chained
    /// since migration 195): each is printed as a `COPY` line. Register the
    /// identity through the host's attestor FIRST: an identity attached
    /// before its first registration makes that registration abort (AID09);
    /// the verb prints `UNREGISTERED` for an identity the host never
    /// registered. Prints the role-derived memberships of every identity the
    /// act can change, before vs after (as of the window's opening when
    /// `--valid-from` is later than now, `EVALUATED-AT`). Without `--apply`,
    /// the attachment, its copies and their audit rows roll back.
    RoleAttach {
        /// The catalog role key (`role:<lowercase-key>`).
        #[arg(long)]
        role: String,
        /// The agent identity to attach (never a human or a role node: ROL02).
        #[arg(long)]
        agent: Uuid,
        /// When the attachment opens (default: now; never back-dated).
        #[arg(long)]
        valid_from: Option<chrono::DateTime<chrono::Utc>>,
        /// When it closes (default: open-ended).
        #[arg(long)]
        valid_to: Option<chrono::DateTime<chrono::Utc>>,
        /// Recorded on the attachment and in its audit row.
        #[arg(long)]
        reason: String,
        /// Commit. Without it, everything rolls back.
        #[arg(long)]
        apply: bool,
    },
    /// Detach an agent identity from a platform role now: every un-detached
    /// attachment it holds for the role, in any window (through
    /// `epigraph_detach_agent_from_role`). Final per row and sticky per
    /// identity (migration 195): no succession copy admits it again, only an
    /// attachment by name. It also cuts off the copies chained through it and
    /// the successors below it that hold no live attachment made by name;
    /// their role-derived memberships are printed before vs after. Without
    /// `--apply`, the detach and its audit rows roll back.
    RoleDetach {
        /// The catalog role key (`role:<lowercase-key>`).
        #[arg(long)]
        role: String,
        /// The agent identity to detach.
        #[arg(long)]
        agent: Uuid,
        /// Recorded on each detached row and in its audit row.
        #[arg(long)]
        reason: String,
        /// Commit. Without it, everything rolls back.
        #[arg(long)]
        apply: bool,
    },
    /// Who holds a group at an instant. `MEMBER` lines: through its role
    /// bindings (migration 165), each role holder and each agent registered
    /// to one. `DIRECT` lines: the group's own live roster rows (what
    /// `group-member add` writes). Read-only.
    GroupRoster {
        /// The group.
        #[arg(long)]
        group: Uuid,
        /// The instant (RFC 3339; default now). The binding and the role
        /// window are read at this instant; links, allowances and
        /// registrations as they are now.
        #[arg(long)]
        at: Option<chrono::DateTime<chrono::Utc>>,
    },
    /// Change a keyless team group's roster (migration 164): add, remove (a
    /// revoke; the row is kept) or set a member's role. Each act audited.
    GroupMember {
        #[command(subcommand)]
        action: GroupMemberAction,
    },
    /// Register a HUMAN operator (migration 122's audited registry). Only the
    /// agent of an active human OAuth client can be registered.
    RegisterHumanOperator {
        /// The human's own agent id.
        #[arg(long)]
        agent: Uuid,
        /// The human's own OAuth client (`oauth_clients.id`, an ACTIVE
        /// `human` client of `--agent`) this registration is for. Required:
        /// the human test keys on this one client, and the application role
        /// may insert `oauth_clients` rows, so it is never inferred.
        #[arg(long)]
        client: Uuid,
        /// Recorded on the registry row and in the audit row.
        #[arg(long)]
        reason: String,
        /// Commit. Without it, the call and its audit row roll back.
        #[arg(long)]
        apply: bool,
    },
    /// Register the agent that IS a system role (migration 148), e.g. the
    /// workflow-ingest system agent. IMMUTABLE once applied: no revoke, no
    /// re-point. Register BEFORE rotating the agent's key and BEFORE arming.
    RegisterSystemAgent {
        /// The role (`workflow-ingest`, `legacy-ingest` or `mcp-server`: the
        /// HTTP MCP server's own agent, whose `claims:admin` borrow migration
        /// 439 records; pass `--key-not-legacy-ok`, it never held a legacy
        /// key).
        #[arg(long)]
        role: String,
        /// The agent id that is that role's system agent. Exactly one of
        /// this and `--create-agent`.
        #[arg(long)]
        agent: Option<Uuid>,
        /// Create a NEW agent for the role (a random public key whose secret
        /// never existed: nobody can sign as it) and register it, in one
        /// transaction. For a principal that writes and signs nothing
        /// (`legacy-ingest`, the legacy ingest-marker backfill's `by`).
        #[arg(long, conflicts_with = "agent")]
        create_agent: bool,
        /// With `--create-agent`: the new agent's display name.
        #[arg(long, default_value = "legacy ingest")]
        display_name: String,
        /// Recorded on the registry row and in the audit row.
        #[arg(long)]
        reason: String,
        /// Commit. Without it, the call and its audit row roll back.
        #[arg(long)]
        apply: bool,
        /// Apply although the agent's current key is NOT the role's legacy
        /// public-constant key (an agent that never held it). Without it,
        /// `--apply` refuses such an agent: the registration would protect the
        /// new key and leave the legacy one free to be re-created.
        #[arg(long)]
        key_not_legacy_ok: bool,
    },
    /// Revoke a human operator's registration. Final for that row: every agent
    /// live-linked to the human stops authoring (OPL01).
    RevokeHumanOperator {
        /// The human's agent id.
        #[arg(long)]
        agent: Uuid,
        /// Recorded on the row and in the audit row.
        #[arg(long)]
        reason: String,
        /// Commit. Without it, the call and its audit row roll back.
        #[arg(long)]
        apply: bool,
    },
    /// Retire ONE existing LIVE operator link (migration 191): the agent stops
    /// acting for its operator, which keeps ownership of its claims. Audited
    /// (`operator.link_retired`) and idempotent (an already-retired link is
    /// reported and nothing is written). Refused while the agent still holds a
    /// live writer/admin row in the operator's group, unless
    /// `--revoke-membership`. Exits 1 when the agent has no link.
    /// Set the default of agents a live human operator operates (migration
    /// 209): where a claim write that names no visibility lands. `--private`
    /// sends it to the agent's home group (the operator's personal group)
    /// ahead of the operator's own default team; `--group` names a team the
    /// agent may write; `--clear` makes it inherit the operator's default
    /// again. Refuses (exit 1) an `--operator` that is not a registered live
    /// human operator, then runs migration 209's definer with `--operator`
    /// stamped as the principal, which refuses (exit 1) unless it holds a
    /// LIVE, non-retired operator link to every listed agent (or is the agent
    /// itself). One transaction for all agents (all or nothing), one
    /// `agent.default_group_set` audit row per agent.
    #[command(group(clap::ArgGroup::new("default").required(true).args(["group", "private", "clear"])))]
    SetDefaultGroup {
        /// The live human operator on whose authority this runs.
        #[arg(long)]
        operator: Uuid,
        /// An agent it operates. Repeat for several.
        #[arg(long = "agent", required = true)]
        agents: Vec<Uuid>,
        /// A team the agent may write.
        #[arg(long)]
        group: Option<Uuid>,
        /// A private default.
        #[arg(long)]
        private: bool,
        /// No default of its own: inherit the operator's.
        #[arg(long)]
        clear: bool,
        /// Commit. Without it, every call and audit row roll back.
        #[arg(long)]
        apply: bool,
    },
    /// Recover a privatization plan (backlog bb682f72): `abort` a running or
    /// stranded one (`drain_jobs` exit 5), then `revert` it; or
    /// `purge-sealed-centroids`, the one-off pass for the centroids and
    /// memberships of clusters with a sealed member (backlog 06cdffaa); or
    /// `clear-sealed-map-rows`, the same for cluster labels and map membership
    /// rows. Each is a dry run without `--apply`.
    Privatization {
        #[command(subcommand)]
        action: PrivatizationAction,
    },
    RetireLink {
        /// The linked agent's id.
        #[arg(long)]
        agent: Uuid,
        /// Recorded in the audit row.
        #[arg(long)]
        reason: String,
        /// Revoke the agent's live writer/admin rows in the operator's group
        /// in the same act (a retired identity may hold no write authority).
        #[arg(long)]
        revoke_membership: bool,
        /// Commit. Without it, the call and its audit row roll back.
        #[arg(long)]
        apply: bool,
    },
    /// Give a role's running successor the group back after its root
    /// identity was detached (migration 264): attach the root by name (or
    /// keep its live row made by name), detach the successor's stale
    /// succession copy and attach the successor by name, in one audited act.
    /// Refused (ROL04, nothing written) unless a copy written fresh from the
    /// root's row would admit the successor.
    RestoreRoleSuccessor {
        /// The role key the identities are attached to.
        #[arg(long)]
        role: String,
        /// The identity the operator attached by name (and detached), whose
        /// row the successor's stale copy chains through. It must have held
        /// a row made by name for the role (refused ROL04 otherwise): a
        /// middle identity that only ever held copies is not a root.
        #[arg(long)]
        root: Uuid,
        /// The identity the job runs now.
        #[arg(long)]
        successor: Uuid,
        /// When the root's NEW row ends (RFC 3339; default never). Only when
        /// the root is not attached by name now; the successor's row ends
        /// with the root's.
        #[arg(long)]
        valid_to: Option<chrono::DateTime<chrono::Utc>>,
        /// Recorded on the new rows, the detach and the audit row.
        #[arg(long)]
        reason: String,
        /// Commit. Without it, every row and audit row roll back.
        #[arg(long)]
        apply: bool,
    },
    /// Approve ONE PENDING OAuth client (migration 188 made approval a
    /// maintenance act): `epigraph_oauth_client_approve` sets it `active` with
    /// exactly the `--scope`s given, and this verb writes its own audit row
    /// beside the definer's, in one transaction. Refused for a client that is
    /// not `pending`, for `platform:admin`, and for an admin-only scope while
    /// migration 128 is armed.
    #[command(group(clap::ArgGroup::new("which").required(true).args(["client", "client_id"])))]
    ApproveClient {
        /// The client's `oauth_clients.id` row uuid.
        #[arg(long)]
        client: Option<Uuid>,
        /// The client's `client_id` string (what `/oauth/register` returns),
        /// mapped to its row.
        #[arg(long)]
        client_id: Option<String>,
        /// A scope to grant (repeatable; at least one). Exactly these become
        /// the client's `granted_scopes`.
        #[arg(long = "scope", required = true)]
        scopes: Vec<String>,
        /// The approving client's `oauth_clients.id`, recorded by the definer
        /// as the client's `created_by` (the prior value is in the audit row).
        #[arg(long)]
        approved_by: Option<Uuid>,
        /// The `oauth_clients.id` of the client that answers for this one,
        /// written as its `owner_id` (migration 348). REQUIRED for an `agent`
        /// client (`/oauth/register` gives it none); refused for any other
        /// client, which keeps the owner it was created with. Must be
        /// another, active client.
        #[arg(long)]
        owner: Option<Uuid>,
        /// Recorded in the audit row. Required, not blank.
        #[arg(long)]
        reason: String,
        /// Commit. Without it, the approval and its audit rows roll back.
        #[arg(long)]
        apply: bool,
    },
    /// Suspend ONE OAuth client (`oauth_clients.id`): status `suspended`, every
    /// live refresh chain revoked, one `oauth.client_suspended` audit row, in
    /// one transaction. Already-minted access tokens stay valid until they
    /// expire (printed). Idempotent; a revoked client is refused.
    SuspendClient(ClientStatusArgs),
    /// Revoke ONE OAuth client (`oauth_clients.id`), final: status `revoked`,
    /// every live refresh chain revoked, one `oauth.client_revoked` audit row,
    /// in one transaction. Already-minted access tokens stay valid until they
    /// expire (printed). Idempotent.
    RevokeClient(ClientStatusArgs),
    /// Allow ONE service or agent OAuth client's agent to write as a bound
    /// agent of a registered human operator (migration 149's author-binding
    /// allowlist), without linking it: the client keeps its HTTP token. The
    /// client must be active, have minted at least once, and be its agent's
    /// only non-revoked client. Exits 3 when the allowance is recorded but
    /// does not bind (ALLOWED-BUT-INEFFECTIVE).
    AllowAuthorBindingClient {
        /// The OAuth client (`oauth_clients.id`, a `service` or `agent` client).
        #[arg(long)]
        client: Uuid,
        /// The registered human operator's agent id.
        #[arg(long)]
        operator: Uuid,
        /// Recorded on the registry row and in the audit row.
        #[arg(long)]
        reason: String,
        /// Also revoke every writer/admin row the client's agent holds in a
        /// group its operator does not write (listed as FOREIGN-WRITE either
        /// way). A group's last admin row is kept and reported.
        #[arg(long)]
        revoke_foreign_writes: bool,
        /// Commit. Without it, the call and its audit row roll back.
        #[arg(long)]
        apply: bool,
    },
    /// Revoke a client's author-binding allowance. Final for that client:
    /// mint a new client to allow again. Prints ALREADY-REVOKED (exit 0) for
    /// a revoked allowance, and NOT-ALLOWED (exit 1) when no allowance row
    /// names the client.
    RevokeAuthorBindingClient {
        /// The OAuth client (`oauth_clients.id`).
        #[arg(long)]
        client: Uuid,
        /// Recorded on the row and in the audit row.
        #[arg(long)]
        reason: String,
        /// Commit. Without it, the call and its audit row roll back.
        #[arg(long)]
        apply: bool,
    },
    /// Register ONE active `service` OAuth client's agent as a team-authority
    /// reader (migration 431): it may then ask `GET /api/v1/groups/:id/
    /// authority/:agent_id` about any group (with the `groups:authority`
    /// scope). The client must have minted at least once and be its agent's
    /// only non-revoked client; the agent must be unlinked, no human operator
    /// and no system agent. Idempotent for a live registration.
    RegisterTeamAuthorityReader {
        /// The OAuth client (`oauth_clients.id`, a `service` client).
        #[arg(long)]
        client: Uuid,
        /// Recorded on the registry row and in the audit row.
        #[arg(long)]
        reason: String,
        /// Commit. Without it, the call and its audit row roll back.
        #[arg(long)]
        apply: bool,
    },
    /// Revoke a client's team-authority reader registration. Final for that
    /// client: mint a new client to register again. Prints ALREADY-REVOKED
    /// (exit 0) for a revoked registration, and NOT-REGISTERED (exit 1) when
    /// no registration names the client.
    RevokeTeamAuthorityReader {
        /// The OAuth client (`oauth_clients.id`).
        #[arg(long)]
        client: Uuid,
        /// Recorded on the row and in the audit row.
        #[arg(long)]
        reason: String,
        /// Commit. Without it, the call and its audit row roll back.
        #[arg(long)]
        apply: bool,
    },
    /// Record a LIVE operator link for ONE agent (migration 107's
    /// `epigraph_link_operator`), binding it to a human operator (migration
    /// 122). Run by a host before it spawns the agent: under D9 the agent's own
    /// app DSN cannot record the link. Idempotent.
    Link {
        /// An existing agent id.
        #[arg(long)]
        agent: Option<Uuid>,
        /// With `--agent-system-prompt-hash`: the identity a stdio
        /// `epigraph-mcp` derives (`EPIGRAPH_AGENT_MODEL`). The agent is
        /// created as `epigraph-mcp` would create it if it does not exist yet.
        #[arg(long)]
        agent_model: Option<String>,
        /// The lowercase-hex BLAKE3 prompt hash (`EPIGRAPH_AGENT_SYSTEM_PROMPT_HASH`).
        #[arg(long)]
        agent_system_prompt_hash: Option<String>,
        /// A keyed identity's 32-byte identity public key, as 64 hex chars
        /// (`EPIGRAPH_AGENT_IDENTITY_PUBKEY`). The agent must already exist
        /// (the host's registration creates it); it is never created here.
        #[arg(long)]
        identity_pubkey: Option<String>,
        /// The human operator's agent id.
        #[arg(long)]
        operator: Uuid,
        /// Also revoke every writer/admin row the agent holds in a group its
        /// operator does not write (listed as FOREIGN-WRITE either way). A
        /// group's last admin row is kept and reported.
        #[arg(long)]
        revoke_foreign_writes: bool,
        /// Perform the link. Without it, everything runs in a transaction that
        /// is rolled back.
        #[arg(long)]
        apply: bool,
    },
    /// Turn operator-binding enforcement ON for this database (migration 122),
    /// once and irreversibly, after reporting every agent that wrote claims
    /// recently and is not bound to a human operator.
    ArmOperatorBinding {
        /// The census window: agents that authored claims in this many days.
        #[arg(long, default_value_t = 14)]
        recent_days: i32,
        /// Arm even though the census lists unbound recent writers (their
        /// writes are refused from then on).
        #[arg(long)]
        allow_unbound_writers: bool,
        /// Arm. Without it, only the report is printed.
        #[arg(long)]
        apply: bool,
    },
    /// Tie every legacy author (an agent that authored a tier-A row and has no
    /// operator link) to a HUMAN operator with a RETIRED link, in one audited
    /// call (migration 122). Skipped agents are listed with the reason.
    LinkLegacyAuthors {
        /// The human operator's agent id.
        #[arg(long)]
        operator: Uuid,
        /// Agent ids never to tie (one per line; `#` comments allowed).
        #[arg(long)]
        exclude_agents_file: Option<PathBuf>,
        /// Skip, as `recent_writer`, every agent that authored a claim in this
        /// many days: it may still be running and wants a LIVE link.
        #[arg(long, default_value_t = 30, conflicts_with = "no_quiet_window")]
        quiet_days: i64,
        /// Tie recent writers too (no quiet window).
        #[arg(long)]
        no_quiet_window: bool,
        /// Commit. Without it, the call runs in a transaction that is rolled
        /// back.
        #[arg(long)]
        apply: bool,
    },
    /// Move every claim owned by a LINKED author's own personal group into its
    /// operator's personal group (`reown-claims` with `--derived follow-claim`
    /// over the claims the predicate selects). Resumable: a re-run selects
    /// what is left. Run one instance at a time.
    ReownLinked {
        /// The operator's agent id.
        #[arg(long)]
        operator: Uuid,
        /// Where to write the undo manifest. Must not exist; use a new path
        /// per run.
        #[arg(long)]
        manifest_out: PathBuf,
        /// Perform the writes. Without it, every batch rolls back.
        #[arg(long)]
        apply: bool,
        /// Claims per transaction.
        #[arg(long, default_value_t = 200)]
        batch_size: usize,
        /// `lock_timeout` for each batch (a PostgreSQL interval).
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
        /// Who owns the legacy corpus (as `epigraph-tenancy-backfill run`):
        /// `operator` moves every linked author's personal-group claims;
        /// `platform` only LIVE-linked authors'. Required.
        #[arg(long, value_enum)]
        legacy_owner: reown_linked::LegacyOwner,
    },
    /// Record a RETIRED operator link for each agent id in a file.
    LinkRetired {
        /// One agent UUID per line; `#` comments and blank lines ignored.
        #[arg(long)]
        agents_file: PathBuf,
        /// The operator's agent id.
        #[arg(long)]
        operator: Uuid,
        /// Retire FORMER shared HTTP signers (batch HTTP-id, migration 116):
        /// the principals, besides the operator, that the listed agents'
        /// OPERATED_BY auth-lineage names and whose every write through them
        /// the operator attests is its own (comma-separated; may be empty).
        /// Without this flag each id goes through 107's retire, which refuses
        /// a shared signer. With it, `--agents-file` must list exactly one id.
        #[arg(long, value_delimiter = ',', num_args = 0..)]
        attest_shared_signer: Option<Vec<Uuid>>,
        /// Perform the calls. Without it, every call runs in a transaction that
        /// is rolled back.
        #[arg(long)]
        apply: bool,
    },
    /// Move the listed claims, and the rows they carry, into the operator's
    /// personal group.
    ReownClaims {
        /// One claim UUID per line; only these claims are ever touched.
        #[arg(long)]
        claims_file: PathBuf,
        /// The operator's agent id.
        #[arg(long)]
        operator: Uuid,
        /// What a derived row written by an agent NOT linked to the operator
        /// does. Required: it is a policy decision, so there is no default.
        #[arg(long, value_enum)]
        derived: reown::DerivedMode,
        /// Where to write the undo manifest. Must not exist. Written and
        /// fsynced before the first write under `--apply`.
        #[arg(long)]
        manifest_out: PathBuf,
        /// Perform the writes. Without it, every batch runs in its own
        /// transaction that is rolled back when the batch ends.
        #[arg(long)]
        apply: bool,
        /// Claims per transaction.
        #[arg(long, default_value_t = 200)]
        batch_size: usize,
        /// `lock_timeout` for each batch (a PostgreSQL interval).
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
        /// Opt-in evidence hiding. With none of these the run is unchanged.
        #[command(flatten)]
        hide: hide::HideArgs,
    },
    /// Report, and with `--apply` hide and pin, selected evidence on the
    /// operator's claims. Reversed by `reown-reverse --manifest`.
    HideEvidence {
        /// One claim UUID per line: the claims whose evidence is in scope.
        #[arg(long)]
        claims_file: PathBuf,
        /// The operator's agent id.
        #[arg(long)]
        operator: Uuid,
        #[command(flatten)]
        hide: hide::HideArgs,
        /// Hide the selected rows. Needs `--confirm-hide <N>` and
        /// `--manifest-out`, and the kernel pin guard (migration 110).
        #[arg(long)]
        apply: bool,
        /// Where to write the undo manifest under `--apply`. Must not exist.
        /// Written and fsynced before the write.
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        /// Recorded on every pin.
        #[arg(
            long,
            default_value = "hidden by the operator (epigraph-operator hide-evidence)"
        )]
        reason: String,
        /// `lock_timeout` for the write (a PostgreSQL interval).
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
    },
    /// Move listed PUBLIC claims, and every row that follows them, into a
    /// target group with visibility `group` (the audited admin privatization
    /// act). Reversed exactly by `reown-reverse --manifest`.
    RestrictClaims {
        /// One claim UUID per line; only these claims are ever touched.
        #[arg(long)]
        claims_file: PathBuf,
        /// The group the claims move into: an existing, active group (not
        /// world or seed) of which `--operator` is a live admin.
        #[arg(long)]
        target_group: Uuid,
        /// The operator (a person's agent id) the act is attributed to in the
        /// audit row.
        #[arg(long)]
        operator: Uuid,
        /// Where to write the undo manifest. Must not exist. Written and
        /// fsynced before any write under `--apply`.
        #[arg(long)]
        manifest_out: PathBuf,
        /// Perform the writes. Without it, every batch runs in its own
        /// transaction that is rolled back, and no manifest or audit row is
        /// written.
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the dry run's eligible claim count, repeated back.
        #[arg(long)]
        confirm_count: Option<usize>,
        /// Proceed although legacy permissive policies mean the restriction is
        /// not enforced; the run and its audit row then say UNENFORCED.
        #[arg(long)]
        accept_unenforced: bool,
        /// Also move public claims owned by a group other than the world
        /// group. Off by default: only the world-owned corpus moves. A public
        /// claim the target itself owns is narrowed in place (owner unchanged).
        #[arg(long)]
        allow_non_world_owner: bool,
        /// The decision this act carries out, recorded in the manifest and the
        /// audit row. Required under `--apply`.
        #[arg(long, default_value = "")]
        ruling: String,
        /// Why, recorded in the manifest and the audit row. Required under
        /// `--apply`.
        #[arg(long, default_value = "")]
        reason: String,
        /// Claims per transaction.
        #[arg(long, default_value_t = 200)]
        batch_size: usize,
        /// Stop after this many batches (a re-run with a new manifest picks up
        /// the rest).
        #[arg(long)]
        max_batches: Option<usize>,
        /// `lock_timeout` for each batch (a PostgreSQL interval).
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
        /// How many claims the dry run lists row by row.
        #[arg(long, default_value_t = 3)]
        sample: usize,
    },
    /// Move listed claims that are group-private in the source group (and
    /// every row that follows only them) to the target group, keeping
    /// visibility `group`; never makes anything public. Reversed exactly by
    /// `reown-reverse --manifest`.
    RegroupClaims {
        /// One claim UUID per line; only these claims are ever touched.
        #[arg(long)]
        claims_file: PathBuf,
        /// The group the claims are in now (`('group', source)`); `--operator`
        /// must be a live admin of it.
        #[arg(long)]
        source_group: Uuid,
        /// The group the claims move into: an active team or community group
        /// of which `--operator` is a live admin, or the operator's OWN
        /// personal group (never another person's, nor an operated agent's).
        #[arg(long)]
        target_group: Uuid,
        /// The operator (a registered human operator's agent id) the act is
        /// attributed to in the audit row.
        #[arg(long)]
        operator: Uuid,
        /// Where to write the undo manifest. Must not exist. Written and
        /// fsynced before any write under `--apply`.
        #[arg(long)]
        manifest_out: PathBuf,
        /// Perform the writes. Without it, every batch runs in its own
        /// transaction that is rolled back, and no manifest or audit row is
        /// written.
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the dry run's eligible claim count, repeated back.
        #[arg(long)]
        confirm_count: Option<usize>,
        /// The decision this act carries out, recorded in the manifest and the
        /// audit row. Required under `--apply`.
        #[arg(long, default_value = "")]
        ruling: String,
        /// Why, recorded in the manifest and the audit row. Required under
        /// `--apply`.
        #[arg(long, default_value = "")]
        reason: String,
        /// Claims per transaction. Each batch holds `SHARE ROW EXCLUSIVE` on
        /// `edges`, blocking every write to it on the instance while it runs.
        #[arg(long, default_value_t = 200)]
        batch_size: usize,
        /// `lock_timeout` for each batch (a PostgreSQL interval).
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
        /// How many claims the dry run lists row by row.
        #[arg(long, default_value_t = 3)]
        sample: usize,
        /// Hold (HELD `irreversible`), instead of moving, every claim an
        /// `IRREVERSIBLE-EDGE` names: a claim `reown-reverse` could not
        /// reverse. Each batch is probed first in a rolled-back transaction.
        #[arg(long)]
        refuse_irreversible: bool,
    },
    /// Classify the belief-propagation factors that do not match the edge
    /// they name (A null source edge, A2 unparseable, B dangling, C1 pair, C2
    /// type, C3 potential mismatch, D retracted edge, D2 retracted edge whose
    /// pair has an in-force edge of the same factor type, E a missing or
    /// retired claim; the decomposition rows are never touched), and, with
    /// `--apply`, delete the selected classes (C1-C3: delete, then mint the
    /// edge's factor afresh with the edge trigger's mapping; D2: keep, re-keyed
    /// to the in-force edge). A dry run writes the review
    /// manifest; an apply deletes exactly what that reviewed dry run listed,
    /// or nothing. Reversed exactly by `factor-audit-reverse`.
    FactorAudit {
        /// The classes to select (repeatable, or comma-separated): A, A2, B,
        /// C1, C2, C3, D, D2, E, or their full names.
        #[arg(long = "class", required = true)]
        classes: Vec<String>,
        /// With `--class A` alone: select only the rows with no frame.
        #[arg(long)]
        unframed_only: bool,
        /// The person's agent id the act is attributed to (the audit row).
        #[arg(long)]
        operator: Uuid,
        /// Where to write the manifest (must not exist): the review on a dry
        /// run, the undo record on an apply (fsynced before the first write).
        #[arg(long)]
        manifest_out: PathBuf,
        /// Perform the repair. Needs `--reviewed`, `--ruling`, `--reason`.
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the dry run's manifest: the live selection must
        /// equal it, id for id and class for class.
        #[arg(long)]
        reviewed: Option<PathBuf>,
        /// The decision this act carries out (manifest and audit row).
        #[arg(long, default_value = "")]
        ruling: String,
        /// Why (manifest and audit row).
        #[arg(long, default_value = "")]
        reason: String,
        /// How many ids per class the run prints.
        #[arg(long, default_value_t = 3)]
        sample: usize,
        /// `lock_timeout` for the transaction (a PostgreSQL interval).
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
        /// `statement_timeout` for the transaction (a PostgreSQL interval).
        #[arg(long, default_value = "10min")]
        statement_timeout: String,
    },
    /// Reverse one applied `factor-audit` manifest exactly (remove the
    /// factors it minted, put back every factor it deleted, whole), or refuse
    /// it whole and write nothing.
    FactorAuditReverse {
        #[arg(long)]
        manifest: PathBuf,
        /// The person's agent id the reversal is attributed to.
        #[arg(long)]
        operator: Uuid,
        /// Why (audit row). Required under `--apply`.
        #[arg(long, default_value = "")]
        reason: String,
        /// Perform the reversal (otherwise it runs and rolls back).
        #[arg(long)]
        apply: bool,
        /// `lock_timeout` for the transaction (a PostgreSQL interval).
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
        /// `statement_timeout` for the transaction (a PostgreSQL interval).
        #[arg(long, default_value = "10min")]
        statement_timeout: String,
    },
    /// Move listed workflow LINEAGES (every generation, the plan claims they
    /// execute, the rows those carry, and their plan edges) out of the source
    /// group into a TEAM group, keeping every row's visibility
    /// (`--visibility keep`) or narrowing it to the team (`--visibility
    /// group`); or, with `--target-group` equal to the source and
    /// `--visibility group`, narrow them IN PLACE within the source group.
    /// Only `('public', source)` rows change. Reversed exactly by
    /// `reown-reverse --manifest`.
    ReownWorkflows {
        /// One `workflows.canonical_name` per line (`#` comments and blank
        /// lines ignored); only these lineages are ever touched.
        #[arg(long, required_unless_present = "lineage", conflicts_with = "lineage")]
        canonical_names_file: Option<PathBuf>,
        /// Move ONE lineage into a target that already owns a generation of
        /// it (a lineage every other act holds by design: the target may own
        /// it natively). A catch-up MOVE (needs `--visibility group`, never
        /// `--from-visibility group` or `--after-manifest`): the source's
        /// public and private generations and their own rows narrow into the
        /// target's private state beside the target's generations, which are
        /// recorded as seen and never written. The dry run lists the source's
        /// generations, the target's, and the target's head (its highest
        /// generation there); a run is refused, with nothing written, unless
        /// that head is `--expect-target-head`. A sealed row holds the
        /// lineage. Audited and reversed exactly like every reown-workflows
        /// act.
        #[arg(long, requires = "expect_target_head")]
        lineage: Option<String>,
        /// With `--lineage`: the target's head of the lineage (a `workflows`
        /// id) that the operator reviewed in the dry run.
        #[arg(long, requires = "lineage")]
        expect_target_head: Option<Uuid>,
        /// The team group the lineages move into: active, `kind = 'team'`, and
        /// `--operator` is a live admin of it. Or the source group itself, for
        /// an in-place narrowing (needs `--visibility group`).
        #[arg(long)]
        target_group: Uuid,
        /// `keep`: every moved row stays public. `group`: every moved row
        /// becomes group-visible to the target (an audited narrowing that
        /// bumps the atlas layout epoch; re-run `atlas_layout --apply` after).
        #[arg(long, default_value = "keep")]
        visibility: String,
        /// The state rows move FROM. `public` (the default): the public act
        /// above. `group`: a PRIVATE MOVE (needs `--visibility group`, never
        /// `--catch-up`): only `('group', source)` generations and plan claims
        /// change, each ending `('group', target)`, whole lineages only, with
        /// their rows and plan edges; a public generation or unshared public
        /// plan claim holds its lineage. The target is another group: an
        /// active team or community group `--operator` administers, or the
        /// operator's OWN personal group. Nothing becomes public.
        #[arg(long, default_value = "public")]
        from_visibility: String,
        /// With `--visibility group`: catch a lineage up to a narrowing that
        /// already ran. Takes only a lineage with a generation already in the
        /// target state (recorded as seen, never written); its other
        /// generations are STRAY (the source's public state, or in a move the
        /// source's private state). A lineage with none in the target state is
        /// the main act's: skipped, or held. Only the stray generations' own
        /// rows (their workflow rows, the private plan claims only they
        /// execute, and those claims' plan edges) may pass into the target
        /// state; every other row keeps the hand-off rule, so a private
        /// derived row or an edge to a row outside the plans holds the lineage
        /// (exit 3 under `--apply`). Audited and reversed like the main act.
        /// In a move the act must be on record: see `--after-manifest`. In
        /// place no act need be: a plain `--catch-up` narrows the source's
        /// public generations of any lineage with a generation in its private
        /// state.
        #[arg(long)]
        catch_up: bool,
        /// With `--catch-up`, repeatable: the manifest of the act the catch-up
        /// follows (and of any earlier catch-up of it), from the same source
        /// and target. A move's catch-up takes a lineage only when one of its
        /// target-state generations is a row such a manifest moved into the
        /// target state; any other lineage with a target-state generation (one
        /// the target may own natively) is held by design and reported, and
        /// no act of this tool takes it. Without it, a move's catch-up holds
        /// every such lineage. In place it is checked but not needed. A held
        /// lineage is not a hand-off: an `--apply` that holds only such
        /// lineages exits 0.
        #[arg(long = "after-manifest")]
        after_manifest: Vec<PathBuf>,
        /// The operator (a person's agent id) the act is attributed to.
        #[arg(long)]
        operator: Uuid,
        /// The group rows are taken from. Default: the operator's personal
        /// group. Otherwise a group `--operator` is a live admin of (not
        /// required under `--override-personal-source`).
        #[arg(long)]
        from_group: Option<Uuid>,
        /// An audited operator OVERRIDE of a private move, naming the OWNER
        /// (a person's agent id) of the `--from-group` personal group: only
        /// with `--from-visibility group --visibility group`. It admits that
        /// person's own personal group as the source, which a private move
        /// otherwise refuses whoever administers it, when the group is
        /// active and that registered human operator's own personal group,
        /// the owner is a live member of `--target-group`, the target is an
        /// active team group `--operator` (a registered human operator)
        /// administers, and `--ruling` and `--reason` are given, on the dry
        /// run too. The operator need not administer the source. The run
        /// prints every live member of the source (SOURCE-MEMBER), naming
        /// each who loses read; the manifest header and the audit row record
        /// the owner. Reversed exactly by `reown-reverse --manifest`.
        #[arg(long, requires = "from_group")]
        override_personal_source: Option<Uuid>,
        /// Where to write the undo manifest. Must not exist. Written and
        /// fsynced before any write under `--apply`.
        #[arg(long)]
        manifest_out: PathBuf,
        /// Perform the writes. Without it, every batch runs in its own
        /// transaction that is rolled back, and no manifest or audit row is
        /// written.
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the dry run's ELIGIBLE-WORKFLOW-ROWS, repeated back.
        #[arg(long)]
        confirm_count: Option<usize>,
        /// The decision this act carries out (manifest and audit row).
        /// Required under `--apply`.
        #[arg(long, default_value = "")]
        ruling: String,
        /// Why (manifest and audit row). Required under `--apply`.
        #[arg(long, default_value = "")]
        reason: String,
        /// Lineages per transaction (lineages that share a plan row are never
        /// split across two).
        #[arg(long, default_value_t = 25)]
        batch_size: usize,
        /// `lock_timeout` for each batch (a PostgreSQL interval).
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
    },
    /// Stamp the document ingest's marker (as migration 208's reserved
    /// labels, outside the signed attestation) onto every legacy
    /// ingest-shaped edge written before `--written-before`: `agent -authored->
    /// paper`, `paper -asserts-> claim`, and an `agent -asserts-> claim`
    /// closing a legacy authored -> paper -> claim chain. One principal per
    /// PAPER: its one classified ingest signer when all of its real-signed
    /// authored and paper asserts edges name one, else the registered
    /// `legacy-ingest` principal; an agent assertion takes its (oldest
    /// in-force, else oldest) chain's paper's. Writes an ingest record for
    /// every stamped assertion (a creation record only where provable). Dry
    /// run (default) is read-only. Reversed by `reverse-ingest-markers
    /// --manifest`.
    BackfillIngestMarkers {
        /// A bulk-attestation signer: it never decides a paper's principal.
        /// Repeat for each.
        #[arg(long = "attestation-signer")]
        attestation_signers: Vec<Uuid>,
        /// A real ingesting agent: a paper all of whose real-signed authored
        /// and paper asserts edges it signed takes it as principal. Repeat for
        /// each. `--apply` refuses while any signer of those edges is in
        /// neither list (agent -> claim signers need no classification).
        #[arg(long = "ingest-signer")]
        ingest_signers: Vec<Uuid>,
        /// Only edges written before this moment (RFC 3339, e.g.
        /// 2026-11-10T06:00:00Z: the maintenance window's start, with ingest
        /// stopped) are stamped. Required under `--apply`; give the dry run
        /// the same value. Recorded in the manifest and the audit row.
        #[arg(long, value_parser = backfill_markers::parse_written_before)]
        written_before: Option<chrono::DateTime<chrono::Utc>>,
        /// Perform the writes. Without it, the census only (read-only).
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the dry run's TOTAL edges_to_stamp, repeated back.
        #[arg(long)]
        confirm_count: Option<u64>,
        /// Where to write the undo manifest (must not exist). Required under
        /// `--apply`; fsynced before each batch's write.
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        /// The decision this act carries out (manifest and audit row).
        #[arg(long, default_value = "")]
        ruling: String,
        /// Why (manifest and audit row).
        #[arg(long, default_value = "")]
        reason: String,
        /// Do not write creation records for legacy literature claims (they
        /// get non-creation records instead).
        #[arg(long)]
        no_creation_records: bool,
        /// Edges per transaction.
        #[arg(long, default_value_t = 2000)]
        batch_size: usize,
        /// Stop after this many batches. A paper-assertion batch writes its
        /// stamps' ingest records in its own transaction, so every committed
        /// batch carries its records however the run stops (this bound, a
        /// failed batch, a lock timeout, or the process killed). A re-run
        /// with a new manifest, the same --written-before and the same signer
        /// lists picks up the rest.
        #[arg(long)]
        max_batches: Option<usize>,
        /// `lock_timeout` for each batch (a PostgreSQL interval).
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
        /// `statement_timeout` for the read-only census.
        #[arg(long, default_value = "10min")]
        statement_timeout: String,
    },
    /// Reverse a `backfill-ingest-markers` run from its manifest: for every
    /// batch the manifest records as committed, newest first and each in one
    /// transaction, delete the ingest records it wrote and remove the two
    /// labels each recorded edge was given (only while it still carries
    /// them). Dry run rolls back.
    ReverseIngestMarkers {
        /// The run's manifest.
        #[arg(long)]
        manifest: PathBuf,
        /// Commit. Without it, every batch is rolled back.
        #[arg(long)]
        apply: bool,
        /// `lock_timeout` for each batch.
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
    },
    /// Write the stored `evidence -> claim` edge every evidence row lacks
    /// (backlog 2d60f619), through the same writer every evidence insert
    /// calls: `supports`, or `refutes` where the row's BBAs argue against its
    /// claim. Rows with any edge to their claim (any relationship, any state)
    /// are left alone and counted; a SEALED row is written like any other (the
    /// edge has no content and takes its endpoints' meet) and counted on its
    /// own line. Dry run (default) is
    /// read-only. Reversed by `reverse-evidence-edges --manifest`.
    BackfillEvidenceEdges {
        /// Perform the writes. Without it, the census only (read-only).
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the dry run's `to_write`, repeated back.
        #[arg(long)]
        confirm_count: Option<u64>,
        /// Where to write the undo manifest (must not exist). Required under
        /// `--apply`; fsynced before each batch's commit.
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        /// Why (manifest and audit row). Required under `--apply`.
        #[arg(long, default_value = "")]
        reason: String,
        /// Evidence rows per transaction.
        #[arg(long, default_value_t = 1000)]
        batch_size: usize,
        /// Stop after this many batches; a re-run (new manifest) continues.
        #[arg(long)]
        max_batches: Option<usize>,
        /// `lock_timeout` for each batch (a PostgreSQL interval).
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
        /// `statement_timeout` for the read-only census.
        #[arg(long, default_value = "10min")]
        statement_timeout: String,
    },
    /// Reverse a `backfill-evidence-edges` run from its manifest: delete
    /// exactly the edges it wrote, each only while it still runs from the
    /// recorded evidence to the recorded claim with the recorded
    /// relationship and nobody has built on it since (an edge retracted, or
    /// keying an edge-keyed BBA, is kept and counted). An applied reversal
    /// holds the backfill's advisory lock. Dry run rolls back.
    ReverseEvidenceEdges {
        /// The run's manifest.
        #[arg(long)]
        manifest: PathBuf,
        /// Commit. Without it, every batch is rolled back.
        #[arg(long)]
        apply: bool,
        /// `lock_timeout` for each batch.
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
    },
    /// Replace the verbatim source passage in old literature evidence rows of
    /// papers whose licence does not permit keeping it with its locator and
    /// BLAKE3 hash, and re-sign each row with the server signer (backlog
    /// a27d2afa). The dry run (default) is a read-only census. `--apply`
    /// needs --expect-count (its `to_strip`), --confirm-strip (its digest of
    /// the rows), --manifest-out (ids, hashes and the replaced signatures
    /// only), --reason, --signing-key-file and --signer.
    /// A row is taken only when its old signature proves its signer and that
    /// signer is named: by --marker-signer for a `Source: ... Passage: '...'`
    /// body, by --bare-signer for a bare `Page <n>` one. With none named,
    /// nothing is stripped. --confirm-strip covers the signers named.
    /// Pause ingest and licence work first: a batch stops the run (exit 2)
    /// while another session has an open write on papers or edges, or when
    /// what its rows rest on changed before it read them again. A change from
    /// that reading to the end of the commit is not seen: only the pause
    /// covers it.
    /// NOT REVERSIBLE: ingesting the source again does not restore a stripped
    /// passage on a claim that already exists, only on claims it creates.
    /// Claims and figure rows are never touched.
    StripEvidencePassages {
        /// Perform the writes. Without it, the census only (read-only).
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the dry run's `to_strip`, repeated back.
        #[arg(long)]
        expect_count: Option<u64>,
        /// Under `--apply`, the digest the dry run prints over the rows to
        /// strip: their texts and new bodies, what says no licence permits
        /// them, their signers, and the papers and licences read for them. Also
        /// over the signers named and the ids this run takes, so give the dry
        /// run the same --batch-size and --max-batches.
        #[arg(long)]
        confirm_strip: Option<String>,
        /// Where to write the manifest (must not exist). Required under
        /// `--apply`; fsynced before each batch's commit.
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        /// Why (manifest and audit row). Required under `--apply`.
        #[arg(long, default_value = "")]
        reason: String,
        /// The server signer's Ed25519 private key: a file of 64 hex
        /// characters only its owner can read. Required under `--apply`.
        #[arg(long)]
        signing_key_file: Option<PathBuf>,
        /// The agent that key signs for; refused unless the database admits
        /// the key for it now. Required under `--apply`.
        #[arg(long)]
        signer: Option<Uuid>,
        /// An agent whose bare `Page <n>` / `Full document` bodies are source
        /// passages (the literature CLI's signer). Repeatable; every other
        /// signer's are listed with sample ids and left alone.
        #[arg(long = "bare-signer")]
        bare_signers: Vec<Uuid>,
        /// An agent whose `Source: ... Passage: '...'` bodies may be stripped:
        /// one whose signing key is known to be its holder's alone. Repeatable;
        /// every other signer's are counted and left alone. A row its signature
        /// does not prove stays, named signer or not.
        #[arg(long = "marker-signer")]
        marker_signers: Vec<Uuid>,
        /// Literature rows read per transaction. The dry run prints the ids each
        /// batch takes.
        #[arg(long, default_value_t = 1000)]
        batch_size: usize,
        /// Stop after this many committed batches.
        #[arg(long)]
        max_batches: Option<usize>,
        /// `lock_timeout` for each batch (a PostgreSQL interval).
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
        /// `statement_timeout` for each statement.
        #[arg(long, default_value = "10min")]
        statement_timeout: String,
    },
    /// Check a `strip-evidence-passages` run from its manifest, read-only:
    /// every recorded row's body, content hash and signature under the
    /// recorded signer, then the census. Exits 3 unless every row verifies and
    /// none is left to strip; else 4 while a row the strip leaves alone still
    /// holds text no licence is shown to permit and --accept-held does not name
    /// that row and that text (each is printed with its text's hash); else 0.
    VerifyEvidenceStrip {
        /// The run's manifest.
        #[arg(long)]
        manifest: PathBuf,
        /// Held rows accepted as they are: a file of
        /// `<evidence id><TAB><hash><TAB><reason>` lines, the hash being the
        /// one this verb prints for the row (`#` comments and blank lines
        /// skipped).
        #[arg(long)]
        accept_held: Option<PathBuf>,
        /// `statement_timeout` for the read-only census.
        #[arg(long, default_value = "10min")]
        statement_timeout: String,
    },
    /// Move the world-owned public edges with a WORKFLOW end (migration 413's
    /// measure) to the owner group of the workflow they belong to: a workflow
    /// source's own group, else the target workflow's (backlog 367c0615; the
    /// deploy-time step of 413). Visibility never changes. A dry run unless
    /// --apply, which needs --confirm-count (the dry run's ELIGIBLE-EDGES),
    /// --ruling, --reason and --manifest-out; one transaction and one
    /// security_events row. Reversed by `reverse-workflow-edges --manifest`.
    ReownWorkflowEdges {
        /// The registered human operator this act is made under, checked
        /// live and named in the audit row.
        #[arg(long)]
        operator: Uuid,
        /// Where the undo record is written (create_new) under --apply.
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        #[arg(long)]
        confirm_count: Option<usize>,
        #[arg(long, default_value = "")]
        ruling: String,
        #[arg(long, default_value = "")]
        reason: String,
        #[arg(long)]
        apply: bool,
    },
    /// List the workflows whose row, claims and `executes` edges do not share
    /// one visibility and owner group (backlog 159c1462), those whose readers
    /// differ first. Operation atoms are left out: workflows share them.
    /// Read-only; it repairs nothing.
    ListSplitPlans {
        /// Also list retired workflows.
        #[arg(long)]
        include_retired: bool,
    },
    /// Reverse a `reown-workflow-edges` run from its manifest: each recorded
    /// edge still at its recorded post tuple goes back to its prior tuple
    /// (compare-and-swap); one moved since is held (exit 3 under --apply).
    /// One transaction and one security_events row. Dry run rolls back.
    ReverseWorkflowEdges {
        /// The run's manifest.
        #[arg(long)]
        manifest: PathBuf,
        /// The registered human operator this reversal is made under.
        #[arg(long)]
        operator: Uuid,
        #[arg(long, default_value = "")]
        reason: String,
        #[arg(long)]
        apply: bool,
    },
    /// Classify the current claims that still carry the legacy fuzzy-dedup
    /// residue (`properties.deduped_by = fuzzy_dedup_claims`, no supersedes,
    /// no retired claim's canonical) by what their `deduped_into` names
    /// (backlog cfc7ee0a). `--apply` STRIPS the stale `deduped` label and
    /// `deduped_*` properties from classes P2..P6 (the un-mark's own strip,
    /// reversed by `reverse-legacy-dedup-residue`), or with `--convert-exact`
    /// CONVERTS class P1 (into a current claim with the same content hash)
    /// into real dedup marks through the audited act and cascade (reversed by
    /// `unmark_duplicate`). Rows with a dedup identity edge, P1 pairs across
    /// owner groups or visibilities, and P1 chain cycles are held. Dry run
    /// (default) is read-only.
    LegacyDedupResidue {
        /// Perform the writes. Without it, the census only (read-only).
        #[arg(long)]
        apply: bool,
        /// Convert class P1 instead of stripping P2..P6.
        #[arg(long)]
        convert_exact: bool,
        /// Under `--apply`, the dry run's count for this mode, repeated back.
        #[arg(long)]
        confirm_count: Option<u64>,
        /// Where to write the manifest (must not exist). Required under
        /// `--apply`.
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        /// Why (manifest and audit rows). Required under `--apply`.
        #[arg(long, default_value = "")]
        reason: String,
        /// The agent every conversion is attributed to. Required under
        /// `--apply --convert-exact`.
        #[arg(long)]
        acting_agent: Option<Uuid>,
        /// Rows (strip) or pairs (convert) per batch.
        #[arg(long, default_value_t = 500)]
        batch_size: usize,
        /// Act on at most this many rows or pairs; a re-run continues.
        #[arg(long)]
        limit: Option<usize>,
        /// Sample ids printed per class.
        #[arg(long, default_value_t = 5)]
        sample: usize,
        /// P1 pairs printed (the precision sample); default `--sample`.
        #[arg(long)]
        sample_p1: Option<usize>,
        /// `lock_timeout` for each strip batch.
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
        /// `statement_timeout` for the census.
        #[arg(long, default_value = "10min")]
        statement_timeout: String,
    },
    /// Reverse a `legacy-dedup-residue` strip from its manifest: put back
    /// each claim's labels and `deduped_*` properties exactly, only while the
    /// claim still lacks them (a changed claim is held, exit 3). Dry run rolls
    /// back.
    ReverseLegacyDedupResidue {
        /// The strip run's manifest.
        #[arg(long)]
        manifest: PathBuf,
        /// Commit. Without it, every batch is rolled back.
        #[arg(long)]
        apply: bool,
        /// `lock_timeout` for each batch.
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
    },
    /// Collapse the current claims sharing one `(content_hash, agent_id)`
    /// into one survivor per group (the oldest, or the one member that
    /// supersedes a claim) through the audited dedup act and cascade
    /// (backlog 5ff7a0c9), so the partial unique index can follow. Groups
    /// across owner groups or visibilities, groups with two successors, and
    /// un-marked pairs are held. Dry run (default) is read-only; reversed by
    /// `unmark_duplicate` on each collapsed claim.
    ReconcileHashAgentDuplicates {
        /// Perform the collapses. Without it, the census only (read-only).
        #[arg(long)]
        apply: bool,
        /// Hold groups whose members differ in owner group or visibility.
        /// Always on; accepted so a run states it.
        #[arg(long)]
        hold_cross_group: bool,
        /// Under `--apply`, the dry run's `to_collapse`, repeated back.
        #[arg(long)]
        confirm_count: Option<u64>,
        /// Where to write the manifest (must not exist). Required under
        /// `--apply`.
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        /// Why (manifest and audit rows). Required under `--apply`.
        #[arg(long, default_value = "")]
        reason: String,
        /// The agent every collapse is attributed to. Required under
        /// `--apply`.
        #[arg(long)]
        acting_agent: Option<Uuid>,
        /// Pairs per batch (one audit row each).
        #[arg(long, default_value_t = 500)]
        batch_size: usize,
        /// Collapse at most this many pairs; a re-run continues.
        #[arg(long)]
        limit: Option<usize>,
        /// Sample groups printed.
        #[arg(long, default_value_t = 5)]
        sample: usize,
        /// `statement_timeout` for the census.
        #[arg(long, default_value = "10min")]
        statement_timeout: String,
    },
    /// Give every claim retired before the typed retirement record existed
    /// its record (`retired_kind`, `retired_into`, and `retired_at` /
    /// `retired_by` from exact sources only), classified from its pointers
    /// and edges. Current claims are never touched. Rows that need a person
    /// are listed (HAND), never written. Dry run (default) is read-only and
    /// prints the count per class. Reversed by `reverse-retirement-types
    /// --manifest`.
    TypeRetirements {
        /// Perform the writes. Without it, the census only (read-only).
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the dry run's `to_type`, repeated back.
        #[arg(long)]
        confirm_count: Option<u64>,
        /// Where to write the undo manifest (must not exist). Required under
        /// `--apply`; fsynced before each batch's commit.
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        /// Why (manifest and audit row). Required under `--apply`.
        #[arg(long, default_value = "")]
        reason: String,
        /// Retired claims per transaction.
        #[arg(long, default_value_t = 2000)]
        batch_size: usize,
        /// Stop after this many batches; a re-run (new manifest) continues.
        #[arg(long)]
        max_batches: Option<usize>,
        /// `lock_timeout` for each batch (a PostgreSQL interval).
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
    },
    /// Compare each retired claim's typed record with the pointers and edges its
    /// act wrote (backlog de65d02f): one line per claim that differs, then the
    /// counts. Exit 3 when any does, 0 when none does. A claim retired with no
    /// record is counted, not listed. A record that says no provenance (written
    /// before migration 489) and has no edge is a NO-EDGE line and its own
    /// count, and does not set the exit code: a `type-retirements` of that time
    /// typed claims from their pointers alone. Read-only; it repairs nothing.
    RetirementDrift {
        /// The most claims to list, of each kind of line. The counts always cover all.
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Reverse a `type-retirements` run from its manifest: clear exactly the
    /// records it wrote (restoring each row's prior time and actor), each only
    /// while the row is still retired with the kind and pointer the run wrote.
    /// A batch the manifest does not mark committed is skipped and listed
    /// (UNCONFIRMED). Dry run rolls back.
    ReverseRetirementTypes {
        /// The run's manifest.
        #[arg(long)]
        manifest: PathBuf,
        /// Commit. Without it, the reversal is rolled back.
        #[arg(long)]
        apply: bool,
        /// `lock_timeout` for the transaction.
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
    },
    /// Retire listed claims as WITHDRAWN: no successor, no `supersedes` link.
    /// Each current claim is retired, gets a `claim_withdrawals` record, and
    /// becomes inert (its outgoing edges' live BBAs on current claims are
    /// removed and the holders re-derived). Dry run by default; audited;
    /// reversed by `withdraw-claims-reverse --manifest`.
    WithdrawClaims {
        /// One claim UUID per line; only these claims are ever touched.
        #[arg(long)]
        claims_file: PathBuf,
        /// The registered human operator the act is attributed to.
        #[arg(long)]
        operator: Uuid,
        /// Perform the withdrawal. Needs `--confirm-count`, `--manifest-out`,
        /// `--ruling` and `--reason`. Without it the whole act runs in a
        /// transaction that is rolled back.
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the dry run's withdrawal count, repeated back.
        #[arg(long)]
        confirm_count: Option<usize>,
        /// Where the undo manifest goes. Must not exist. Written and synced
        /// before the COMMIT.
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        /// The decision this act carries out, recorded in every record and the
        /// audit row. Required under `--apply`.
        #[arg(long, default_value = "")]
        ruling: String,
        /// Why, recorded in every record and the audit row. Required under
        /// `--apply`.
        #[arg(long, default_value = "")]
        reason: String,
        /// `lock_timeout` for the transaction (a PostgreSQL interval).
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
        /// Turn a belief-mode refusal into a warning (tests; a recorded
        /// operator override).
        #[arg(long, hide = true)]
        allow_mode_skew: bool,
    },
    /// Reverse one applied `withdraw-claims` manifest: revive each claim it
    /// withdrew that is still retired, has no successor and still carries the
    /// run's live record, put back its removed BBAs and the holders' caches.
    /// Dry run by default. Exit 3: a claim or row was held.
    WithdrawClaimsReverse {
        /// The manifest `withdraw-claims --apply` wrote.
        #[arg(long)]
        manifest: PathBuf,
        /// The registered human operator the reversal is attributed to.
        #[arg(long)]
        operator: Uuid,
        /// Perform the reversal. Needs `--reason`.
        #[arg(long)]
        apply: bool,
        /// Why, recorded in the audit row. Required under `--apply`.
        #[arg(long, default_value = "")]
        reason: String,
        /// `lock_timeout` for the transaction (a PostgreSQL interval): a
        /// claim row another session holds longer is HELD, not waited on.
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
        /// Turn a belief-mode refusal into a warning (tests; a recorded
        /// operator override).
        #[arg(long, hide = true)]
        allow_mode_skew: bool,
    },
    /// Remove an explicit list of `frames` rows (test or probe frames), with
    /// the rows that cascade from them, refusing any frame a real claim or
    /// another row still depends on. Audited. Exit 3: at least one listed
    /// frame was refused (nothing is written under `--apply` then).
    DeleteFrames {
        /// One frame UUID per line; only these frames are ever removed.
        #[arg(long)]
        ids_file: PathBuf,
        /// One claim UUID per line: the test claims whose BBAs, frame
        /// assignments and cached beliefs on the listed frames may be removed
        /// with them. A frame-keyed row of any other claim refuses its frame.
        #[arg(long)]
        companion_claims_file: Option<PathBuf>,
        /// Remove the frames. Needs `--confirm-delete <N>` and `--actor`.
        #[arg(long, requires = "actor")]
        apply: bool,
        /// Under `--apply`, the planned frame count, repeated back.
        #[arg(long)]
        confirm_delete: Option<usize>,
        /// Recorded in the audit row.
        #[arg(long)]
        reason: String,
        /// `lock_timeout` for the write (a PostgreSQL interval).
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
        /// The custodian the delete is done for (required with `--apply`): a
        /// registered human holding a live role:platform-custodian
        /// assignment. Deleting a frame is a custodial act (migration 410).
        #[arg(long)]
        actor: Option<Uuid>,
    },
    /// Revoke every dynamically registered (RFC 7591) client that never
    /// completed an authorization and is older than the floor. Audited, one
    /// row per client. Without `--apply`, the change is rolled back.
    SweepDcrClients {
        /// Only clients registered more than this many hours ago (at least 1).
        #[arg(long, default_value_t = 24)]
        older_than_hours: u32,
        /// Recorded in each audit row.
        #[arg(long)]
        reason: Option<String>,
        /// Commit the revocations and their audit rows.
        #[arg(long)]
        apply: bool,
    },
    /// List every dynamically registered client (any status) with its
    /// authorization-code count and whether `sweep-dcr-clients` would take it.
    /// Read-only.
    ListDcrClients {
        /// The floor the `sweepable` column is computed for (at least 1).
        #[arg(long, default_value_t = 24)]
        older_than_hours: u32,
    },
    /// Add `edges:write` and `evidence:write` to every ACTIVE client that
    /// holds `claims:write` (both scope arrays) and to each of its live
    /// refresh tokens that holds `claims:write` (migration 362), one
    /// `oauth.write_scopes_reprovisioned` audit row per client. Dry run
    /// (default) rolls back. With `--reverse --manifest F`, restore the exact
    /// prior arrays of a run (exit 3: a client or chain changed since and was
    /// held).
    ReprovisionWriteScopes {
        /// Recorded in every audit row (and the manifest).
        #[arg(long)]
        reason: String,
        /// Commit. A forward run needs `--confirm-count` and
        /// `--manifest-out`.
        #[arg(long)]
        apply: bool,
        /// Under a forward `--apply`, the dry run's client count, repeated back.
        #[arg(long, conflicts_with = "reverse")]
        confirm_count: Option<usize>,
        /// Under a forward `--apply`, where to write the undo manifest (must
        /// not exist); fsynced before the commit.
        #[arg(long, conflicts_with = "reverse")]
        manifest_out: Option<PathBuf>,
        /// Undo a run from its manifest instead (`--manifest`).
        #[arg(long, requires = "manifest")]
        reverse: bool,
        /// The run's manifest, for `--reverse`.
        #[arg(long, requires = "reverse")]
        manifest: Option<PathBuf>,
    },
    /// Name another owner for listed ACTIVE agent OAuth clients.
    /// The owner must be another, active client, as at approval. One listed id
    /// that breaks a rule stops the whole run (exit 3). Dry run (default) rolls
    /// back and prints old and new owner, and whether each client was
    /// self-registered or created with an owner. A change that would close an
    /// ownership cycle is refused. Nothing is revoked: an access token already
    /// minted names the old owner until it expires (at most 15 minutes for an
    /// agent client). `--reverse --manifest F` restores the recorded
    /// owners (exit 3: a client changed since and was held).
    ReownOauthClients {
        /// `oauth_clients.id`s, one per line (`#` comments allowed).
        #[arg(long, required_unless_present = "reverse", conflicts_with = "reverse")]
        clients_file: Option<PathBuf>,
        /// The `oauth_clients.id` that answers for the listed agents.
        #[arg(long, required_unless_present = "reverse", conflicts_with = "reverse")]
        owner: Option<Uuid>,
        /// Recorded in the audit row and the manifest.
        #[arg(long)]
        reason: String,
        /// Commit. A forward run needs `--confirm-count` and `--manifest-out`.
        #[arg(long)]
        apply: bool,
        /// Under a forward `--apply`, the dry run's count, repeated back.
        #[arg(long, conflicts_with = "reverse")]
        confirm_count: Option<usize>,
        /// Under a forward `--apply`, the dry run's digest of every old and new
        /// owner, repeated back.
        #[arg(long, conflicts_with = "reverse")]
        confirm_plan: Option<String>,
        /// Under a forward `--apply`, the undo manifest to write (must not exist).
        #[arg(long, conflicts_with = "reverse")]
        manifest_out: Option<PathBuf>,
        /// Undo a run from its manifest instead (`--manifest`).
        #[arg(long, requires = "manifest")]
        reverse: bool,
        /// The run's manifest, for `--reverse`.
        #[arg(long, requires = "reverse")]
        manifest: Option<PathBuf>,
    },
    /// Store the right type on listed software agents typed `human`.
    /// `human` is the column's default, so software created without a type
    /// carries it. An agent typed anything else is refused, and so is one that
    /// anything on record says is a person: a human-operator registration, a
    /// human OAuth client, an operator link naming it, an ORCID, a paper it
    /// authored. No such record proves nothing: read each AGENT line. One
    /// refused id stops the whole run (exit 3). Dry run (default) rolls back.
    /// LEGACY-PARENT marks an agent no legacy succession can be recorded from
    /// once it is retyped. `--reverse --manifest F` restores `human` (exit 3:
    /// an agent changed or was attached to a role since, and was held).
    RetypeAgents {
        /// Agent ids, one per line (`#` comments allowed).
        #[arg(long, required_unless_present = "reverse", conflicts_with = "reverse")]
        agents_file: Option<PathBuf>,
        /// The type to store: `llm` or `software_agent`.
        #[arg(long, value_parser = retype_agents::parse_type,
              required_unless_present = "reverse", conflicts_with = "reverse")]
        to: Option<epigraph_db::SignerAgentType>,
        /// Recorded in the audit row and the manifest.
        #[arg(long)]
        reason: String,
        /// Commit. A forward run needs `--confirm-count`, `--confirm-plan` and
        /// `--manifest-out`.
        #[arg(long)]
        apply: bool,
        /// Under a forward `--apply`, the dry run's count, repeated back.
        #[arg(long, conflicts_with = "reverse")]
        confirm_count: Option<usize>,
        /// Under a forward `--apply`, the dry run's digest, repeated back.
        #[arg(long, conflicts_with = "reverse")]
        confirm_plan: Option<String>,
        /// Under a forward `--apply`, the undo manifest to write (must not exist).
        #[arg(long, conflicts_with = "reverse")]
        manifest_out: Option<PathBuf>,
        /// Undo a run from its manifest instead (`--manifest`).
        #[arg(long, requires = "manifest")]
        reverse: bool,
        /// The run's manifest, for `--reverse`.
        #[arg(long, requires = "reverse")]
        manifest: Option<PathBuf>,
    },
    /// Record the group of listed prompt snapshots that name none. THIS CANNOT
    /// BE UNDONE: a recorded group can never be changed or cleared (migration
    /// 388), and no reverse verb exists. The agent's operator can read the
    /// snapshot from then on if that person writes the group. A snapshot that
    /// already has a group is reported and never changed; one the list does
    /// not cover stays readable by admins only and is listed. A line that
    /// differs from a group recorded for the same folder under any agent, or
    /// from another line of the list for that folder, or whose snapshots the
    /// agent's operator could not read, is refused unless the matching
    /// `--allow-` flag is given. One line that cannot be applied stops the
    /// whole run (exit 3). Dry run (default) rolls back.
    BackfillSnapshotGroups {
        /// Tab-separated lines `agent<TAB>folder<TAB>group` (two uuids and the
        /// snapshot's exact folder name; `#` comments allowed).
        #[arg(long)]
        list: PathBuf,
        /// Recorded in the audit row and the manifest.
        #[arg(long)]
        reason: String,
        /// Commit; needs `--confirm-count` and `--manifest-out`.
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the dry run's snapshot count, repeated back.
        #[arg(long)]
        confirm_count: Option<usize>,
        /// Under `--apply`, the dry run's digest of the snapshots, their
        /// groups, their readers and the folders' other groups, repeated back.
        #[arg(long)]
        confirm_plan: Option<String>,
        /// Under `--apply`, where to write the record of what was set (must
        /// not exist).
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        /// Accept a line whose folder has another group, recorded under any
        /// agent or given by another line. Recorded in the audit row.
        #[arg(long)]
        allow_group_mismatch: bool,
        /// Accept a line whose snapshots only admins would read: the agent has
        /// no human operator, or that person does not write the group. Recorded
        /// in the audit row.
        #[arg(long)]
        allow_unreadable: bool,
    },
    /// Arm migration 128's admin-scope switch: from then on every mint strips
    /// the admin-only scopes and every path that hands scopes out refuses
    /// them. Audited. Without `--apply`, the change is rolled back.
    ArmAdminScopes(AdminScopeArgs),
    /// Disarm migration 128's admin-scope switch (the rollback): admin-only
    /// scopes are standing authority again. Audited. Without `--apply`, the
    /// change is rolled back.
    DisarmAdminScopes(AdminScopeArgs),
    /// Grant ONE admin-only scope to a HUMAN's own OAuth client, in both
    /// `allowed_scopes` and `granted_scopes`, with a `security_events` row.
    GrantClientScope(ScopeArgs),
    /// Revoke ONE admin-only scope from a HUMAN's own OAuth client, from both
    /// arrays, with a `security_events` row. A live access token keeps the
    /// scope until it expires; the next refresh drops it.
    RevokeClientScope(ScopeArgs),
    /// Grant `groups:authority`, and no other scope, to ONE active `service` or
    /// `human` OAuth client, in both `allowed_scopes` and `granted_scopes`,
    /// with a `security_events` row. The scope only opens the team-authority
    /// read's route (migration 431): a service client must also be registered
    /// (`register-team-authority-reader`), a human must be a live admin of the
    /// group asked about. A repeat changes and records nothing.
    GrantAuthorityScope(AuthorityScopeArgs),
    /// Revoke `groups:authority`, and no other scope, from ONE OAuth client of
    /// any kind and any status, from both arrays, with a `security_events` row. A live access token keeps the scope until it
    /// expires. A repeat changes and records nothing.
    RevokeAuthorityScope(AuthorityScopeArgs),
    /// Set or correct the recorded SUBMITTER (`metadata.epigraph_submitted_by`)
    /// of selected `workflows` rows, audited; or reverse such a run
    /// (`--reverse <manifest>`). Select with exactly one of --ids-file,
    /// --canonical-names-file, --without-submitter. A row recording another
    /// submitter is HELD unless --force-reassign. A dry run unless --apply,
    /// which needs --confirm-count (the dry run's ELIGIBLE-WORKFLOW-ROWS),
    /// --ruling, --reason and --manifest-out; one transaction and one
    /// security_events row per run. Exits 3 when an --apply (or an applied
    /// reversal) left a selected row unwritten.
    #[command(group(
        clap::ArgGroup::new("selector")
            .required(true)
            .args(["ids_file", "canonical_names_file", "without_submitter", "reverse"])
    ))]
    SetWorkflowSubmitter {
        /// Workflow ids, one per line.
        #[arg(long)]
        ids_file: Option<PathBuf>,
        /// Canonical names, one per line: every generation of each lineage.
        #[arg(long)]
        canonical_names_file: Option<PathBuf>,
        /// Every workflow that records no submitter.
        #[arg(long)]
        without_submitter: bool,
        /// Reverse a manifest an applied run wrote (compare-and-swap per row).
        #[arg(long)]
        reverse: Option<PathBuf>,
        /// The agent to record as submitter.
        #[arg(long, required_unless_present = "reverse", conflicts_with = "reverse")]
        submitter: Option<Uuid>,
        /// The registered human operator this act (or this reversal) is
        /// made under, checked live and named in the audit row.
        #[arg(long)]
        operator: Uuid,
        /// Replace a submitter another agent is recorded as.
        #[arg(long, conflicts_with = "reverse")]
        force_reassign: bool,
        /// Where the undo record is written (create_new) under --apply.
        #[arg(long, conflicts_with = "reverse")]
        manifest_out: Option<PathBuf>,
        #[arg(long, conflicts_with = "reverse")]
        confirm_count: Option<usize>,
        #[arg(long, default_value = "", conflicts_with = "reverse")]
        ruling: String,
        #[arg(long, default_value = "")]
        reason: String,
        #[arg(long)]
        apply: bool,
    },
    /// Re-home the rows migration 074's seed arm stamped onto the memberless
    /// seed group before migration 216: `claims` (each to its author's own
    /// personal group), then `workflows` (to a group the operator names).
    /// Visibility is kept. Dry run by default; reversed by `reown-reverse
    /// --manifest`.
    ReownSeed {
        #[command(subcommand)]
        act: ReownSeedAct,
    },
    /// Restore every row a manifest's run moved to the owner it recorded.
    /// Belief follows a `restrict-claims` or `regroup-claims` manifest back,
    /// but two values stay cleared: a compound's number that counted a moved
    /// claim (0.5 until it is folded again), and a regrouped claim's VOI score.
    ReownReverse {
        /// A manifest to reverse. Repeatable: several are applied newest-first
        /// by their header `created_at`, whatever order they are given in.
        #[arg(long, required = true)]
        manifest: Vec<PathBuf>,
        #[arg(long)]
        apply: bool,
        #[arg(long, default_value_t = 200)]
        batch_size: usize,
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
        /// Tolerate ONE torn final line per manifest (no trailing newline,
        /// not JSON): what a run that crashed mid-append leaves. It is
        /// dropped and printed as a WARN line; every other malformed line is
        /// still refused. Prove first, from the database, that the batch the
        /// torn record belongs to rolled back, and dry-run on a copy. Pass
        /// the crashed manifest together with every manifest a resumed run
        /// wrote, so they are reversed newest first.
        #[arg(long)]
        allow_truncated_tail: bool,
    },
    /// Retract ONE direction of every reciprocal claim pair of a relationship
    /// (backlog 9f9c96a2; only `corroborates`): the edge from the EARLIER
    /// claim is retracted and the one from the later claim kept. Later is
    /// decided by (1) the publication date of each claim's paper, (2)
    /// `claims.created_at`, (3) the lexically larger claim id, recorded as a
    /// tie. Dry run (default) is read-only and prints every pair, its kept
    /// and retracted edges and the deciding step. Reversed by
    /// `reverse-reciprocal-edges --manifest`.
    RetractReciprocalEdges {
        /// The relationship (case-folded); only `corroborates` is accepted.
        #[arg(long)]
        relationship: String,
        /// Retract. Without it, the census only (read-only).
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the dry run's `to_retract`, repeated back.
        #[arg(long)]
        confirm_count: Option<u64>,
        /// Where to write the undo manifest (must not exist; nor may
        /// `<file>.claims`, the touched claims). Required under `--apply`.
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        /// Why (manifest and audit row). Required under `--apply`.
        #[arg(long, default_value = "")]
        reason: String,
        /// Pairs per transaction.
        #[arg(long, default_value_t = 500)]
        batch_size: usize,
        /// `lock_timeout` for each batch (a PostgreSQL interval).
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
        /// `statement_timeout` for the read-only census.
        #[arg(long, default_value = "10min")]
        statement_timeout: String,
    },
    /// Reverse a `retract-reciprocal-edges` run from its manifest: put back
    /// in force exactly the edges it retracted, each only while it still
    /// runs between the recorded endpoints and carries the exact `valid_to`
    /// the run left. Dry run rolls back.
    ReverseReciprocalEdges {
        /// The run's manifest.
        #[arg(long)]
        manifest: PathBuf,
        /// Commit. Without it, every batch is rolled back.
        #[arg(long)]
        apply: bool,
        /// `lock_timeout` for each batch.
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
    },
    /// Retire every in-force edge that repeats another in-force edge of the
    /// same source, target and relationship, keeping one (backlog 54ae8f50).
    /// A row that says anything the kept row does not (another ingest,
    /// position, pipeline, rationale, reader or signer) stays in force and is
    /// listed with the reason; a repeat that keys a live BBA is held. Dry run
    /// (default) is read-only and writes the repeats' ids to `--list-out`;
    /// `--apply` retires the ids of `--list`. Nothing is deleted. Before the
    /// first `--apply`, every binary that writes edges (API, MCP, ingest) must
    /// run this build or a later one: an older one does not record a fact again
    /// once a row of it is retired. Run it when supersessions are quiet: both
    /// lock the same edges. Exit 2 means the run stopped at a failed batch,
    /// which the output names; the batches before it stand. Take a new dry run
    /// and apply its list with a new manifest; keep both manifests. Reversed by
    /// `reverse-repeated-edges --manifest`.
    RetireRepeatedEdges {
        /// A relationship, exactly as stored (repeatable): authored, AUTHORED,
        /// asserts, ingested_claim, processed_by, cites, qualifies, supports
        /// or decomposes_to.
        #[arg(long = "relationship", required = true)]
        relationships: Vec<String>,
        /// Dry run: write the repeats' edge ids, one per line, to this new file.
        #[arg(long)]
        list_out: Option<PathBuf>,
        /// Under `--apply`, the reviewed list: only these edges are retired.
        #[arg(long)]
        list: Option<PathBuf>,
        /// Retire. Without it, the census only (read-only).
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the number of ids in `--list`.
        #[arg(long)]
        confirm_count: Option<u64>,
        /// Where to write the undo manifest (must not exist; nor may
        /// `<file>.claims`, the touched claims). Required under `--apply`.
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        /// Why (manifest and audit rows). Required under `--apply`.
        #[arg(long, default_value = "")]
        reason: String,
        /// Edges per transaction.
        #[arg(long, default_value_t = 200)]
        batch_size: usize,
        /// `lock_timeout` for each batch (a PostgreSQL interval).
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
        /// `statement_timeout` for the read-only census.
        #[arg(long, default_value = "10min")]
        statement_timeout: String,
    },
    /// Reverse a `retire-repeated-edges` run from its manifest: put back in
    /// force exactly the edges it retired, each only while it carries the
    /// exact `valid_to` the run left. A repeat whose kept edge was withdrawn
    /// since is held; one restored on a claim that is no longer current is
    /// listed. Dry run rolls back.
    ReverseRepeatedEdges {
        /// The run's manifest.
        #[arg(long)]
        manifest: PathBuf,
        /// Commit. Without it, every batch is rolled back.
        #[arg(long)]
        apply: bool,
        /// `lock_timeout` for each batch.
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
    },
    /// Store the belief factors older document ingests left out: every
    /// claim-to-claim belief edge whose two claims one paper asserts and that
    /// has no factor. Dry run (default) is read-only, computes each claim's
    /// new belief exactly, prints a summary and writes the plan to `--out`;
    /// it needs nothing but a maintenance login and runs with
    /// `default_transaction_read_only=on`. `--apply` needs the dry run's plan
    /// digest, stores each factor as the document's ingesting agent, in small
    /// batches that can be stopped and resumed. Undone by
    /// `reverse-document-factors --manifest`.
    WireDocumentFactors {
        /// Where to write the machine-readable plan (a new file, readable by
        /// its owner only). Required without `--apply`.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Store the factors. Without it, the dry run.
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the SHA-256 of the calibration.toml the API server
        /// runs with (`sha256sum`). It must be this process's too.
        #[arg(long)]
        confirm_calibration: Option<String>,
        /// Under `--apply`, the approved dry run's `plan digest`. The plan is
        /// computed again and must still be that one.
        #[arg(long)]
        confirm_plan: Option<String>,
        /// Under `--apply`, where to record each stored factor (a new file).
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        /// Why (manifest and audit row). Required under `--apply`.
        #[arg(long, default_value = "")]
        reason: String,
        /// Stop after this many committed batches; a new dry run and
        /// `--apply` go on from there.
        #[arg(long)]
        max_batches: Option<usize>,
        /// `lock_timeout` for each batch (a PostgreSQL interval).
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
        /// `statement_timeout` for each statement of the plan.
        #[arg(long, default_value = "10min")]
        statement_timeout: String,
        /// Apply although the API server's belief modes cannot be read or
        /// differ from this process's.
        #[arg(long)]
        allow_mode_skew: bool,
    },
    /// Retract the factors a `wire-document-factors` run stored, from its
    /// manifest, newest first, each as its signer, and refold each claim.
    /// Dry run (default) counts the rows that still stand.
    ReverseDocumentFactors {
        /// The run's manifest.
        #[arg(long)]
        manifest: PathBuf,
        /// Retract. Without it, the count only.
        #[arg(long)]
        apply: bool,
        /// Why; recorded on each retracted row. Required under `--apply`. The
        /// row of a sealed claim is retracted only with `withheld`; give it to
        /// the dry run too, which names how many rows need it.
        #[arg(long, default_value = "")]
        reason: String,
        /// Under `--apply`, the SHA-256 of the calibration.toml the API server
        /// runs with (`sha256sum`). It must be this process's too.
        #[arg(long)]
        confirm_calibration: Option<String>,
        /// `lock_timeout` for each row.
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
        /// Apply although the API server's belief modes cannot be read or
        /// differ from this process's.
        #[arg(long)]
        allow_mode_skew: bool,
    },
    /// Split a placeholder-keyed paper that merged several works into one
    /// paper per work (backlog 4ef74e83): each work's thesis subtrees move to
    /// a new `urn:epigraph:doc:` paper, their `asserts` edges and
    /// `ingested_claim` records re-pointed with their ingest markers kept.
    /// The dry run (default, read-only) proposes the works from each
    /// thesis's ingest provenance (`--works-out`); `--apply` takes only a
    /// reviewed works file. Reversed by `reverse-split-paper --manifest`.
    SplitPaper {
        /// The merged paper's id.
        #[arg(long)]
        paper: Uuid,
        /// The reviewed works file: `<thesis id> TAB <work label> [TAB
        /// <title>]` per line. Required under `--apply`.
        #[arg(long)]
        works: Option<PathBuf>,
        /// Write the proposed works file here (a new file).
        #[arg(long)]
        works_out: Option<PathBuf>,
        /// The tenancy of each work's new row: the merged row's (`--apply`
        /// then refuses a work holding a claim narrower than it), or the
        /// narrowest its claims need, never wider than the merged row
        /// (backlog 4ab3dd6b).
        #[arg(long, value_enum, default_value_t)]
        work_visibility: split_paper::WorkVisibility,
        /// Split. Without it, the plan only (read-only).
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the dry run's `to_move` (same works file).
        #[arg(long)]
        confirm_count: Option<u64>,
        /// Under `--apply`, the digest the dry run printed of each work's
        /// new row: its title and who may read it.
        #[arg(long)]
        confirm_tenancy: Option<String>,
        /// Where to write the undo manifest (must not exist).
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        /// Why (manifest and audit row). Required under `--apply`.
        #[arg(long, default_value = "")]
        reason: String,
        /// `lock_timeout` for the split's one transaction.
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
    },
    /// Reverse a `split-paper` run from its manifest: re-point every
    /// recorded edge back to the merged paper (only while it is where the run
    /// left it) and delete each work paper the run created once nothing
    /// names it. Dry run rolls back.
    ReverseSplitPaper {
        /// The run's manifest.
        #[arg(long)]
        manifest: PathBuf,
        /// Commit. Without it, the reversal is rolled back.
        #[arg(long)]
        apply: bool,
        /// `lock_timeout` for the reversal's one transaction.
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
    },
    /// Fold a DUPLICATE paper row into the CANONICAL row of the same
    /// document and scope (backlog ab6aa8f4): every edge naming the duplicate
    /// (asserts, ingested_claim, authored, any other; retracted ones too) is
    /// re-pointed with its ingest marker kept, its ingest records are copied
    /// onto the canonical row, and the duplicate is re-keyed to
    /// `urn:epigraph:merged:<id>` through `epigraph_correct_paper_doi`
    /// (audited), in one transaction with a manifest and a `paper.merge`
    /// audit row. Refused (REFUSED lines in the dry run) for two scopes, two
    /// documents, a licensed duplicate or an already retired row. The dry run
    /// (default) is read-only. Reversed by `reverse-merge-papers --manifest`.
    /// An in-force edge that repeats a fact the canonical row already holds
    /// (same principal and tenancy) is re-pointed closed. Run it while no
    /// ingest of the document is in flight: an ingest that found the
    /// duplicate before the merge committed writes onto the retired row.
    MergePapers {
        /// The duplicate row (retired).
        #[arg(long)]
        duplicate: Uuid,
        /// The canonical row (kept).
        #[arg(long)]
        canonical: Uuid,
        /// Merge. Without it, the plan only (read-only).
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the dry run's `to_move`.
        #[arg(long)]
        confirm_count: Option<u64>,
        /// Where to write the undo manifest (must not exist).
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        /// How it is known that the two are one document: same_document_key,
        /// author_confirmed, publication_record or mistaken_undo (manifest,
        /// audit rows). Required under `--apply`.
        #[arg(long, default_value = "")]
        reason: String,
        /// `lock_timeout` for the merge's one transaction.
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
    },
    /// Reverse a `merge-papers` run from its manifest: re-point every
    /// recorded edge back to the duplicate (only while it is where the run
    /// left it) and restore the duplicate's key (only while it holds the
    /// retired key), audited. Copied ingest records stay. Dry run rolls back.
    ReverseMergePapers {
        /// The run's manifest.
        #[arg(long)]
        manifest: PathBuf,
        /// Commit. Without it, the reversal is rolled back.
        #[arg(long)]
        apply: bool,
        /// `lock_timeout` for the reversal's one transaction.
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
    },
    /// Merge a group's author record into another author record, or a public one
    /// into another PUBLIC one with the same ORCID (migration 517), because a
    /// person says the two are one author, through migration 476's audited
    /// definer `epigraph_merge_authors` (backlog 34864fb5): its edges move
    /// onto the canonical record, none becoming readable to anyone new, and
    /// its id then resolves to that one. It ends a kept-distinct mark on the
    /// pair. The dry run (default) calls the definer, then rolls back: it
    /// meets every refusal (a public duplicate without a public document on each
    /// that records the one ORCID, two ORCIDs, a person or an organisation) and
    /// writes nothing. Reverted by
    /// `epigraph_revert_agent_merge(merge, reason)`, which marks the pair.
    MergeAuthors {
        /// The record that stays.
        #[arg(long)]
        canonical: Uuid,
        /// The record that is merged into it: a group's, or a public one.
        #[arg(long)]
        duplicate: Uuid,
        /// How it is known that the two are one author: same_orcid,
        /// author_confirmed, publication_record or mistaken_undo (audit rows).
        /// same_orcid needs the same recorded ORCID on both records.
        #[arg(long)]
        reason: String,
        /// Commit. Without it, the merge is rolled back.
        #[arg(long)]
        apply: bool,
    },
    /// Give a group the older PUBLIC author nodes that only its own papers,
    /// workflows and claims name (backlog 34864fb5; needs migration 475). The
    /// dry run (default) is read-only: it lists the nodes to narrow, and the
    /// ones LEFT public with the reason (a principal, a node that something
    /// outside the group names, an author the group already has). ORGANIZATIONS
    /// are left out: they stay public. RUN IT BEFORE THE GROUP'S WORKFLOWS ARE
    /// INGESTED AGAIN: an ingest that finds no node of the group makes a new
    /// one, and the older public node is then left as it is.
    /// `--apply` does it in one transaction, only for the plan whose count and
    /// digest are repeated, with an `author.scope` audit row and a manifest
    /// that is PRIVATE to the group. EVERY EDGE WRITE WAITS WHILE IT RUNS
    /// (`edges` is locked against writers; `--limit` bounds how long). Run it
    /// while no ingest is in flight: one that had found a node public still
    /// credits it, and then only the group reads that author on the document,
    /// a public one too. Such edges that are committed when the run ends are
    /// listed as LATE and the exit code is 3; the dry run of the reversal lists
    /// them again later. What stays public: each node's `agent.registered`
    /// event, with its name. Reversed by `reverse-scope-authors --manifest`.
    ScopeAuthors {
        /// The group that gets the nodes.
        #[arg(long)]
        group: Uuid,
        /// The most nodes one run narrows; run again for the rest. Edge writes
        /// wait for the whole run.
        #[arg(long, default_value_t = 10)]
        limit: u32,
        /// Narrow. Without it, the plan only (read-only).
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the dry run's `to_narrow`.
        #[arg(long)]
        confirm_count: Option<u64>,
        /// Under `--apply`, the dry run's `digest`: it names the nodes.
        #[arg(long)]
        confirm_digest: Option<String>,
        /// Where to write the undo manifest (must not exist).
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        /// Why (manifest, audit row). Required under `--apply`.
        #[arg(long, default_value = "")]
        reason: String,
        /// `lock_timeout` for the run's one transaction.
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
    },
    /// Reverse a `scope-authors` run from its manifest: each recorded node is
    /// public again under its old key, only while it is as the run left it and
    /// no other row holds that key. The edges stay as they are: one the run
    /// narrowed stays narrow, and so does the author record on it, so a later
    /// public ingest finds the node by its key and not by that record. An edge
    /// that an ingest wrote late (see `scope-authors`) is listed (exit 3), and
    /// `--apply` takes the group off it only when it lies on another group's
    /// row; one on a public row stays as it is. A manifest that is cut off is
    /// refused. Dry run rolls back.
    ReverseScopeAuthors {
        /// The run's manifest.
        #[arg(long)]
        manifest: PathBuf,
        /// Commit. Without it, the reversal is rolled back.
        #[arg(long)]
        apply: bool,
        /// `lock_timeout` for the reversal's one transaction.
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
    },
    /// Correct a paper's DOI, title or journal through migration 376's audited
    /// definers `epigraph_correct_paper_doi` and
    /// `epigraph_correct_paper_metadata` (backlog 75b37199, 0827d7c5).
    /// MAINTENANCE-ONLY: it connects on EPIGRAPH_OPERATOR_MAINTENANCE_DSN
    /// alone (never DATABASE_URL or MAINTENANCE_DATABASE_URL), refuses a
    /// session user that is not a member of `epigraph_maintenance`, and the
    /// definers are EXECUTE-able by that role only. The dry run (default)
    /// prints each field's old -> new value and calls the definers, then
    /// rolls back: it meets every refusal (PKC01..PKC08, PMC01..PMC06) and
    /// writes nothing. `--apply` commits the change, all or nothing, with a
    /// `doi.correct` and/or a `metadata.correct` row in
    /// `paper_correction_audit`.
    PaperCorrect {
        /// The paper's id.
        #[arg(long)]
        paper: Uuid,
        /// The corrected bare DOI, `10.xxxx/...`, in the form ingest stores (an
        /// arXiv paper is `10.48550/arXiv.<id>`, with no version). Omit to leave
        /// it. Refused when another paper of the same scope holds it under any
        /// spelling, or while this paper carries a licence set for its current
        /// key; another scope's holder is only named. `doi:<key>` labels keep
        /// the old key.
        #[arg(long)]
        doi: Option<String>,
        /// The corrected title (omit to leave it).
        #[arg(long)]
        title: Option<String>,
        /// The corrected journal (omit to leave it).
        #[arg(long)]
        journal: Option<String>,
        /// Where the right value was read (recorded on the audit row).
        #[arg(long)]
        reason: String,
        /// Commit. Without it, the definer's call is rolled back.
        #[arg(long)]
        apply: bool,
    },
    /// Clear listed claims' cached belief to NULL (backlog b21671de) through
    /// `clear_claim_belief`, in ONE transaction: each row is locked, its
    /// before-image read, and the clear's read-back recorded in a
    /// belief-cache wave file that `restore_belief_cache --from` undoes by
    /// compare-and-swap. A claim with a non-zero `open_world_mass` is held
    /// (the clear zeroes it and no wave record carries it) unless
    /// `--allow-open-world-loss`. With
    /// `--expect-vacuous`, a cache that is not the explicit vacuous value
    /// (Bel 0, Pl 1, BetP .5, no missing mass, within 1e-9) is held. The dry
    /// run (default) runs every statement and rolls back; `--apply` commits
    /// with one `operator.belief_cache_cleared` audit row. Exit 3: a listed
    /// claim was missing or held.
    ClearBeliefCache {
        /// One claim UUID per line (blank lines and `#` comments ignored);
        /// only these claims are ever touched.
        #[arg(long)]
        claims: PathBuf,
        /// Hold every claim whose cache is not the explicit vacuous value.
        #[arg(long)]
        expect_vacuous: bool,
        /// Clear a claim with a non-zero `open_world_mass` instead of holding
        /// it. The restore does not put that value back; each such claim gets
        /// an `open_world_lost <id> <value>` line, its only record.
        #[arg(long)]
        allow_open_world_loss: bool,
        /// Commit. Needs `--confirm-count` and `--wave-out`.
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the dry run's `cleared` count, repeated back.
        #[arg(long)]
        confirm_count: Option<usize>,
        /// The wave file (the undo record). Must not exist. Every record is
        /// synced before the COMMIT.
        #[arg(long)]
        wave_out: Option<PathBuf>,
        /// The wave name each record carries.
        #[arg(long, default_value = "clear-belief-cache")]
        wave: String,
        /// `lock_timeout` for the transaction (a PostgreSQL interval).
        #[arg(long, default_value = "5s")]
        lock_timeout: String,
    },
    /// Write a frame's `belief_profile` override object (backlog 8773a687)
    /// through the engine's validated writer, refusing the write unless it
    /// queued the recompute of every claim folded on the frame (migration
    /// 404's trigger; ruling a2162099). MAINTENANCE-ONLY: it connects on
    /// EPIGRAPH_OPERATOR_MAINTENANCE_DSN alone. The dry run (default)
    /// writes, counts the queued claims and rolls back; `--apply` wants that
    /// count as `--confirm-count` and commits with one
    /// `operator.frame_belief_profile_set` audit row.
    FrameBeliefProfile {
        #[command(subcommand)]
        act: FrameBeliefProfileAct,
    },
    /// The declared per-agent write scopes (migration 356): list an agent's
    /// declared rows beside its effective grants, grant, revoke, seed them
    /// from live memberships, and reverse an applied run from its manifest.
    /// Every write is a dry run unless `--apply`, and every apply writes a
    /// manifest.
    AgentScopes {
        #[command(subcommand)]
        act: AgentScopesAct,
    },
    /// The papers with a DOI whose authors have no ORCID recorded by the
    /// document ingest, with counts, as JSON on stdout. Reads in one READ
    /// ONLY transaction; no mode writes anything or calls a network service.
    AuthorOrcidReport {
        /// Papers listed (the counts always cover all of them).
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// `statement_timeout` for the read.
        #[arg(long, default_value = "5min")]
        statement_timeout: String,
    },
    /// Report-only data-quality screens of stored claims for likely
    /// hallucinations (backlog a784836c). No mode writes anything: each
    /// check reads in one READ ONLY transaction and prints JSON to stdout.
    HallucinationScreen {
        #[command(subcommand)]
        check: HallucinationCheck,
    },
}

/// The checks of `hallucination-screen`.
#[derive(Subcommand)]
enum FrameBeliefProfileAct {
    /// Set (replace) the frame's `belief_profile` object. Refused before any
    /// connection when the read path would ignore it.
    Set {
        /// The frame's id.
        #[arg(long)]
        frame: Uuid,
        /// The override object as JSON text.
        #[arg(long, conflicts_with = "file")]
        json: Option<String>,
        /// A file holding the override object as JSON.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Why (recorded on the audit row).
        #[arg(long)]
        reason: String,
        /// Commit. Without it, the write and its queue rows are rolled back.
        #[arg(long)]
        apply: bool,
        /// The count of claims the dry run said it queues (required with
        /// `--apply`).
        #[arg(long)]
        confirm_count: Option<u64>,
    },
}

#[derive(Subcommand)]
enum HallucinationCheck {
    /// Check 5, corroboration orphans: the current claims with BetP
    /// (`pignistic_prob`) above 0.8 and no in-force `corroborates` edge,
    /// both as the VIEWER may read them. Deterministic JSON keyed by the run
    /// date (two runs on an unchanged corpus on one date are byte-identical).
    Orphans {
        /// The agent whose read scope the screen applies (its live groups).
        #[arg(long)]
        viewer: Uuid,
        /// The run date the report is labelled with (YYYY-MM-DD; default
        /// today, UTC). A label only: the screen reads the graph as it is
        /// now, whatever date is given.
        #[arg(long)]
        run_date: Option<chrono::NaiveDate>,
    },
    /// Check 4, snowballs: chains of three or more current claims, each
    /// supported by the one before (`supports` edges only), whose ignorance
    /// (plausibility minus belief) rises at every step, both claims and
    /// edges as the VIEWER may read them. One chain per end claim, the
    /// longest. Deterministic JSON, as for `orphans`.
    Snowballs {
        /// The agent whose read scope the screen applies (its live groups).
        #[arg(long)]
        viewer: Uuid,
        /// The run date the report is labelled with (YYYY-MM-DD; default
        /// today, UTC). A label only, as for `orphans`.
        #[arg(long)]
        run_date: Option<chrono::NaiveDate>,
    },
    /// Check 2, contradictions within one paper: pairs of current claims one
    /// paper asserts, joined by an in-force `contradicts` or `refutes` edge,
    /// each at a BetP of at least 0.5 and together above 1 (two claims that
    /// exclude each other are both believed), as the VIEWER may read them. Reads recorded
    /// contradictions only: it does not compare the claims' texts.
    /// Deterministic JSON, as for `orphans`.
    Contradictions {
        /// The agent whose read scope the screen applies (its live groups).
        #[arg(long)]
        viewer: Uuid,
        /// The run date the report is labelled with (YYYY-MM-DD; default
        /// today, UTC). A label only, as for `orphans`.
        #[arg(long)]
        run_date: Option<chrono::NaiveDate>,
    },
}

/// The two acts of `reown-seed`.
#[derive(Subcommand)]
enum ReownSeedAct {
    /// Move every claim the seed group owns, and every row that follows it,
    /// to the claim's AUTHOR's own personal group, keeping visibility. A
    /// claim whose author has no personal group of its own, or that carries a
    /// non-public row, is HELD (an `--apply` then exits 3), except as
    /// `--carry-non-public-for` allows.
    Claims {
        #[command(flatten)]
        common: SeedCommon,
        /// Claims per transaction (one author per batch).
        #[arg(long, default_value_t = 200)]
        batch_size: usize,
        /// A file of claim ids (one per line, `#` comments) for which rule 3
        /// is waived for NON-PUBLIC EDGES only: such an edge moves with its
        /// claim unchanged (its readers are the same before and after), and
        /// the manifest records it so `reown-reverse` restores it exactly. An
        /// unlisted claim with a non-public edge stays HELD, and a listed one
        /// with a non-public row of any other table stays HELD. The ids go
        /// into the manifest header and the audit row.
        #[arg(long)]
        carry_non_public_for: Option<PathBuf>,
    },
    /// Move every workflow lineage with a seed-owned generation (its rows,
    /// its plan edges) into `--target-group`, keeping visibility, as
    /// `reown-workflows --visibility keep` moves it. Refuses while a plan
    /// claim it would move is still seed-owned (run `claims` first), and
    /// reports the `behavioral_executions` rows the seed group still owns.
    Workflows {
        /// The group the lineages move into, named by the operator: an
        /// active team or community group `--operator` administers, or the
        /// operator's OWN personal group. Never world, seed, or another
        /// person's or an operated agent's personal group.
        #[arg(long)]
        target_group: Uuid,
        #[command(flatten)]
        common: SeedCommon,
        /// Lineages per transaction.
        #[arg(long, default_value_t = 25)]
        batch_size: usize,
    },
}

/// What both `reown-seed` acts take.
#[derive(clap::Args)]
struct SeedCommon {
    /// The registered human operator the act is attributed to.
    #[arg(long)]
    operator: Uuid,
    /// Where to write the undo manifest. Must not exist. Written and fsynced
    /// before any write under `--apply`.
    #[arg(long)]
    manifest_out: PathBuf,
    /// Perform the writes. Without it, every batch runs in its own
    /// transaction that is rolled back, and no manifest or audit row is
    /// written.
    #[arg(long)]
    apply: bool,
    /// Under `--apply`, the dry run's eligible count (ELIGIBLE-CLAIMS, or
    /// ELIGIBLE-WORKFLOW-ROWS), repeated back.
    #[arg(long)]
    confirm_count: Option<usize>,
    /// The decision this act carries out (manifest and audit row). Required
    /// under `--apply`.
    #[arg(long, default_value = "")]
    ruling: String,
    /// Why (manifest and audit row). Required under `--apply`.
    #[arg(long, default_value = "")]
    reason: String,
    /// `lock_timeout` for each batch (a PostgreSQL interval).
    #[arg(long, default_value = "5s")]
    lock_timeout: String,
}

/// The arguments of `arm-admin-scopes` and `disarm-admin-scopes`.
#[derive(clap::Args)]
struct AdminScopeArgs {
    /// Why (recorded in the audit event). Required.
    #[arg(long)]
    reason: String,
    /// Commit the change. Without it, the change and its audit event run in a
    /// transaction that is rolled back.
    #[arg(long)]
    apply: bool,
}

/// The arguments of `grant-client-scope` and `revoke-client-scope`.
#[derive(clap::Args)]
#[command(group(clap::ArgGroup::new("mode").required(true).args(["dry_run", "apply"])))]
struct ScopeArgs {
    /// The client's `oauth_clients.id` (a UUID; not the `client_id` string).
    client: Uuid,
    /// An admin-only scope (`epigraph_core::canonical_scopes::ADMIN_ONLY_SCOPES`).
    scope: String,
    /// Run everything, the audit row included, in a transaction that is rolled
    /// back, and print what would change.
    #[arg(long)]
    dry_run: bool,
    /// Commit the change and its audit row.
    #[arg(long)]
    apply: bool,
    /// Recorded in the audit row.
    #[arg(long)]
    reason: Option<String>,
}

/// The arguments of `grant-authority-scope` and `revoke-authority-scope`.
#[derive(clap::Args)]
struct AuthorityScopeArgs {
    /// The client's `oauth_clients.id` (a UUID; not the `client_id` string).
    #[arg(long)]
    client: Uuid,
    /// The scope. Only `groups:authority` is accepted; it is spelled out so
    /// the command line says what it hands out.
    #[arg(long)]
    scope: String,
    /// Recorded in the audit row. Required, not blank.
    #[arg(long)]
    reason: String,
    /// Commit. Without it, the change and its audit row roll back.
    #[arg(long)]
    apply: bool,
}

/// The `group-member` verbs.
#[derive(Subcommand)]
enum GroupMemberAction {
    /// Add an agent to a team group: a registered human, or an agent operated
    /// by one whose operator writes the group (never as admin). In a PERSONAL
    /// group, only `--role writer` of the owner's client-allowlisted agent
    /// (migration 235).
    Add {
        #[command(flatten)]
        target: MemberTarget,
        /// reader, writer or admin.
        #[arg(long)]
        role: String,
    },
    /// Remove (revoke) a member. Refused for the last live admin, and for an
    /// operator whose operated agents are still live members. In a PERSONAL
    /// group, only an agent allowlisted (live or revoked) for its owner.
    Remove {
        #[command(flatten)]
        target: MemberTarget,
    },
    /// Set a live member's role. Refused when it would demote the last live
    /// admin; a promotion meets add's rules again.
    SetRole {
        #[command(flatten)]
        target: MemberTarget,
        /// reader, writer or admin.
        #[arg(long)]
        role: String,
    },
}

/// The arguments `suspend-client` and `revoke-client` share.
#[derive(clap::Args)]
struct ClientStatusArgs {
    /// The client's `oauth_clients.id` (not its `client_id` string).
    #[arg(long)]
    client: Uuid,
    /// Recorded in the audit row. Required, not blank, at most 1000 characters.
    #[arg(long)]
    reason: String,
    /// Commit. Without it, the change and its audit row roll back.
    #[arg(long)]
    apply: bool,
}

/// The `privatization` verbs.
#[derive(Subcommand)]
enum PrivatizationAction {
    /// Set a plan in `applying` or `reverting` to `failed`, with its
    /// `plan.abort` audit row: the applied prefix stays applied. A plan
    /// already `failed` is reported and nothing is written.
    Abort {
        #[command(flatten)]
        plan: PlanAct,
    },
    /// Dispatch a revert of an applied or aborted plan: the drain's revert job
    /// un-applies exactly its applied items. Refused while a seal plan has a
    /// sealed item. `--apply` needs `--plan-digest`, which the dry run prints.
    Revert {
        #[command(flatten)]
        plan: PlanAct,
        /// The plan's digest (`b3:<hex>`), echoed back.
        #[arg(long)]
        plan_digest: Option<String>,
    },
    /// List (or, with `--apply`, delete) the `cluster_centroids` and
    /// `claim_clusters` rows of every cluster with a sealed member, those of its
    /// unsealed members included. It first replaces the stored labels of runs
    /// that hold a sealed claim, as `clear-sealed-map-rows` does, which finds
    /// them through these rows. Afterwards place the unsealed members again,
    /// before `project_to_themes.py`: `cluster_claims.py --assign-only --resume
    /// --run-id <run>`, which leaves the other memberships as they are. A run
    /// left with no centroid needs a new seed instead.
    /// It takes the centroid, and only that, of every other cluster that has
    /// fewer members than its `claim_count`, or none: run it before a run is
    /// assigned again, which counts anew.
    /// `--apply` needs DELETE on both tables, which the maintenance role is not
    /// granted: run it as the table owner. An applied run writes one
    /// `operator.sealed_centroids_purged` audit row.
    PurgeSealedCentroids {
        /// Why; recorded in the audit row.
        #[arg(long)]
        reason: String,
        /// Delete them. Without it, they are only listed.
        #[arg(long)]
        apply: bool,
    },
    /// List (or, with `--apply`, replace with placeholders) the stored labels
    /// of clustering runs that hold a sealed claim, the cluster labels whose
    /// source members cannot be told, and the names of sealed claims' graph
    /// neighbourhoods; and count (or delete) sealed claims' graph cluster and
    /// neighbourhood membership rows and the stored Atlas documents that hold
    /// a sealed claim's text, or a name in a run that drew one (`--apply` takes
    /// both out; those maps are then served again after the next Atlas nightly,
    /// which names them again). Each applied run replaces
    /// every label of a run that holds a sealed claim, also a newer one:
    /// relabel afterwards. The dry run needs the maintenance login; run
    /// `--apply` as the table owner. An applied run writes one
    /// `operator.sealed_map_rows_cleared` audit row.
    ClearSealedMapRows {
        /// Why; recorded in the audit row.
        #[arg(long)]
        reason: String,
        /// Clear them. Without it, they are only reported.
        #[arg(long)]
        apply: bool,
    },
}

/// The arguments `privatization abort` and `revert` share.
#[derive(clap::Args)]
struct PlanAct {
    /// The plan.
    #[arg(long)]
    plan: Uuid,
    /// The registered human the act is attributed to.
    #[arg(long)]
    actor: Uuid,
    /// The actor's live role:platform-custodian assignment (CUS04 otherwise).
    #[arg(long)]
    assignment: Uuid,
    /// Recorded on the custodial act.
    #[arg(long)]
    reason: String,
    /// Commit. Without it, every write rolls back.
    #[arg(long)]
    apply: bool,
}

/// The arguments every `group-member` verb shares.
#[derive(clap::Args)]
struct MemberTarget {
    /// The keyless team group.
    #[arg(long)]
    group: Uuid,
    /// The member's agent id.
    #[arg(long)]
    agent: Uuid,
    /// Recorded in the audit row.
    #[arg(long)]
    reason: String,
    /// Commit. Without it, the change and its audit row roll back.
    #[arg(long)]
    apply: bool,
}

/// The `agent-scopes` verbs.
#[derive(Subcommand)]
enum AgentScopesAct {
    /// Print an agent's declared scope rows beside its effective door grants
    /// (its live memberships, and the classes each role implies). Read-only.
    List {
        #[arg(long)]
        agent: Uuid,
        /// Also print revoked rows.
        #[arg(long)]
        include_revoked: bool,
    },
    /// Grant one or more action classes to an agent in one group, through
    /// `epigraph_agent_scope_grant` (one audited row each). Refused for a key
    /// that already has an un-revoked row. Dry run rolls back.
    Grant {
        #[arg(long)]
        agent: Uuid,
        #[arg(long)]
        group: Uuid,
        /// claim_write, evidence_write, edge_write, label_write,
        /// share_publicize or group_admin. Repeatable.
        #[arg(long = "class", required = true)]
        classes: Vec<String>,
        /// Recorded on each row; the agent can read it in its own audit rows.
        #[arg(long)]
        reason: String,
        /// When the scope opens (default now; never back-dated).
        #[arg(long)]
        valid_from: Option<chrono::DateTime<chrono::Utc>>,
        /// When it closes (default open-ended).
        #[arg(long)]
        valid_to: Option<chrono::DateTime<chrono::Utc>>,
        /// A live role attachment of the agent the scope rides on.
        #[arg(long)]
        role_attachment: Option<Uuid>,
        /// Commit; needs `--manifest-out`.
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the reversal manifest (must not exist).
        #[arg(long)]
        manifest_out: Option<PathBuf>,
    },
    /// Revoke declared scope rows by id, through
    /// `epigraph_agent_scope_revoke` (one audited row each; a revoke is
    /// final). Dry run rolls back.
    Revoke {
        /// Repeatable.
        #[arg(long = "scope", required = true)]
        scopes: Vec<Uuid>,
        #[arg(long)]
        reason: String,
        /// Commit; needs `--manifest-out`.
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the reversal manifest (must not exist).
        #[arg(long)]
        manifest_out: Option<PathBuf>,
    },
    /// Move the scopes riding one role attachment to a live attachment, of the
    /// same role, of the identity taking the role (same group, class and
    /// window end). Writes nothing when the new identity already holds one of
    /// the keys other than live on that attachment. Dry run rolls back.
    Handover {
        /// The attachment giving the scopes up (`role_agents.id`).
        #[arg(long)]
        from_attachment: Uuid,
        /// The attachment taking them.
        #[arg(long)]
        to_attachment: Uuid,
        /// Recorded on each row; both agents can read it.
        #[arg(long)]
        reason: String,
        /// Commit; needs `--manifest-out`.
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the reversal manifest (must not exist).
        #[arg(long)]
        manifest_out: Option<PathBuf>,
    },
    /// Declare today's effective grants: for every agent with an active
    /// OAuth client or a live operator link (registered human operators
    /// skipped; an agent the live scope guard refuses as a human or role node
    /// is skipped and counted), each live membership's classes (writer: claim_write, evidence_write,
    /// edge_write, label_write; admin: those plus share_publicize and
    /// group_admin; reader: none), skipping keys already declared. Prints
    /// per-role and per-group-kind counts. Dry run rolls back.
    Seed {
        /// Required: the only source a seed reads.
        #[arg(long, required = true)]
        from_memberships: bool,
        /// Recorded on each row (with the membership role appended).
        #[arg(long)]
        reason: String,
        /// Commit; needs `--confirm-count` and `--manifest-out`.
        #[arg(long)]
        apply: bool,
        /// Under `--apply`, the dry run's row count, repeated back.
        #[arg(long)]
        confirm_count: Option<usize>,
        /// Under `--apply`, the reversal manifest (must not exist).
        #[arg(long)]
        manifest_out: Option<PathBuf>,
    },
    /// Undo an applied `agent-scopes` run from its manifest: revoke what it
    /// granted, grant again (from now) what it revoked. Exit 3 when a line
    /// was HELD or MISSING. Dry run rolls back.
    Reverse {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        reason: String,
        /// Commit; needs `--manifest-out` (this run's own manifest).
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        manifest_out: Option<PathBuf>,
    },
}

impl AgentScopesAct {
    /// Refuse incomplete options before any connection is made.
    fn validate(&self) -> anyhow::Result<()> {
        match self {
            Self::List { .. } => Ok(()),
            Self::Grant { .. } => agent_scopes::validate_grant(&self.grant_options()),
            Self::Revoke { .. } => agent_scopes::validate_revoke(&self.revoke_options()),
            Self::Handover { .. } => agent_scopes::validate_handover(&self.handover_options()),
            Self::Seed { .. } => agent_scopes::validate_seed(&self.seed_options()),
            Self::Reverse {
                reason,
                apply,
                manifest_out,
                ..
            } => {
                agent_scopes::validate_reason(reason)?;
                agent_scopes::validate_manifest_out(*apply, manifest_out.as_deref())
            }
        }
    }

    fn grant_options(&self) -> agent_scopes::GrantOptions {
        let Self::Grant {
            agent,
            group,
            classes,
            reason,
            valid_from,
            valid_to,
            role_attachment,
            apply,
            manifest_out,
        } = self
        else {
            unreachable!("grant_options of a grant")
        };
        agent_scopes::GrantOptions {
            agent: *agent,
            group: *group,
            classes: classes.clone(),
            reason: reason.clone(),
            valid_from: *valid_from,
            valid_to: *valid_to,
            role_attachment: *role_attachment,
            apply: *apply,
            manifest_out: manifest_out.clone(),
        }
    }

    fn revoke_options(&self) -> agent_scopes::RevokeOptions {
        let Self::Revoke {
            scopes,
            reason,
            apply,
            manifest_out,
        } = self
        else {
            unreachable!("revoke_options of a revoke")
        };
        agent_scopes::RevokeOptions {
            scopes: scopes.clone(),
            reason: reason.clone(),
            apply: *apply,
            manifest_out: manifest_out.clone(),
        }
    }

    fn handover_options(&self) -> agent_scopes::HandoverOptions {
        let Self::Handover {
            from_attachment,
            to_attachment,
            reason,
            apply,
            manifest_out,
        } = self
        else {
            unreachable!("handover_options of a handover")
        };
        agent_scopes::HandoverOptions {
            from_attachment: *from_attachment,
            to_attachment: *to_attachment,
            reason: reason.clone(),
            apply: *apply,
            manifest_out: manifest_out.clone(),
        }
    }

    fn seed_options(&self) -> agent_scopes::SeedOptions {
        let Self::Seed {
            reason,
            apply,
            confirm_count,
            manifest_out,
            ..
        } = self
        else {
            unreachable!("seed_options of a seed")
        };
        agent_scopes::SeedOptions {
            reason: reason.clone(),
            apply: *apply,
            confirm_count: *confirm_count,
            manifest_out: manifest_out.clone(),
        }
    }

    /// Run the verb on the maintenance connection; returns the exit code.
    async fn run(
        &self,
        conn: &mut sqlx::PgConnection,
        who: &client_scope::Operator,
    ) -> anyhow::Result<i32> {
        let (lines, code) = match self {
            Self::List {
                agent,
                include_revoked,
            } => {
                let l = agent_scopes::list(conn, *agent, *include_revoked).await?;
                (agent_scopes::describe_list(&l), 0)
            }
            Self::Grant { .. } => {
                let o = agent_scopes::grant(conn, &self.grant_options(), who).await?;
                (agent_scopes::describe("grant", &o), 0)
            }
            Self::Revoke { .. } => {
                let o = agent_scopes::revoke(conn, &self.revoke_options(), who).await?;
                (agent_scopes::describe("revoke", &o), 0)
            }
            Self::Handover { .. } => {
                let o = agent_scopes::handover(conn, &self.handover_options(), who).await?;
                (agent_scopes::describe_handover(&o), 0)
            }
            Self::Seed { .. } => {
                let o = agent_scopes::seed(conn, &self.seed_options(), who).await?;
                (agent_scopes::describe_seed(&o), 0)
            }
            Self::Reverse {
                manifest,
                reason,
                apply,
                manifest_out,
            } => {
                let o = agent_scopes::reverse(
                    conn,
                    manifest,
                    reason,
                    *apply,
                    manifest_out.as_deref(),
                    who,
                )
                .await?;
                let code = if o.incomplete() { 3 } else { 0 };
                (agent_scopes::describe_reverse(&o), code)
            }
        };
        for line in lines {
            println!("{line}");
        }
        Ok(code)
    }
}

/// What `withdraw-claims` / `withdraw-claims-reverse` settle before connecting.
enum WithdrawPrep {
    Apply {
        opts: withdraw_claims::Options,
        /// The manifest file, created new before any database work.
        manifest: Option<(PathBuf, std::fs::File)>,
    },
    Reverse {
        opts: withdraw_claims::ReverseOptions,
        manifest: withdraw_claims::Manifest,
    },
}

async fn withdraw_validate(command: &Command) -> anyhow::Result<Option<WithdrawPrep>> {
    use epigraph_cli::belief_mode_check::{enforce_build_fold_or_exit, enforce_or_exit, RunIntent};
    let (writes, skew) = match command {
        Command::WithdrawClaims {
            apply,
            allow_mode_skew,
            ..
        }
        | Command::WithdrawClaimsReverse {
            apply,
            allow_mode_skew,
            ..
        } => (*apply, *allow_mode_skew),
        _ => return Ok(None),
    };
    let prep = match command {
        Command::WithdrawClaims {
            operator: op,
            apply,
            confirm_count,
            manifest_out,
            ruling,
            reason,
            lock_timeout,
            ..
        } => {
            let opts = withdraw_claims::Options {
                operator: *op,
                apply: *apply,
                confirm_count: *confirm_count,
                ruling: ruling.clone(),
                reason: reason.clone(),
                manifest_out: manifest_out.clone(),
                lock_timeout: lock_timeout.clone(),
            };
            withdraw_claims::validate(&opts)?;
            WithdrawPrep::Apply {
                opts,
                manifest: None,
            }
        }
        Command::WithdrawClaimsReverse {
            manifest,
            operator: op,
            apply,
            reason,
            lock_timeout,
            ..
        } => {
            let opts = withdraw_claims::ReverseOptions {
                operator: *op,
                reason: reason.clone(),
                apply: *apply,
                lock_timeout: lock_timeout.clone(),
            };
            withdraw_claims::validate_reverse(&opts)?;
            let text = std::fs::read_to_string(manifest)
                .map_err(|e| anyhow::anyhow!("{}: {e}", manifest.display()))?;
            let manifest = withdraw_claims::read_manifest(&text)
                .map_err(|e| anyhow::anyhow!("--manifest {}: {e:#}", manifest.display()))?;
            WithdrawPrep::Reverse { opts, manifest }
        }
        _ => unreachable!("matched above"),
    };
    let intent = if writes {
        RunIntent::Writes
    } else {
        RunIntent::WritesNothing
    };
    enforce_or_exit("epigraph-operator withdraw-claims", intent, skew).await;
    enforce_build_fold_or_exit("epigraph-operator withdraw-claims", intent);
    // The manifest file last, so no refusal above leaves an empty one behind.
    Ok(Some(match prep {
        WithdrawPrep::Apply { opts, .. } if opts.apply => {
            let path = opts.manifest_out.clone().expect("validated");
            let mut open = std::fs::OpenOptions::new();
            open.write(true).create_new(true);
            // Owner-only whatever the umask: the manifest names claims and
            // holds BBA rows of every group.
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
            let file = open.open(&path).map_err(|e| {
                anyhow::anyhow!(
                    "--manifest-out {}: {e} (it must not exist); nothing was done",
                    path.display()
                )
            })?;
            WithdrawPrep::Apply {
                opts,
                manifest: Some((path, file)),
            }
        }
        other => other,
    }))
}

async fn run_withdraw(
    db: &operator::OperatorDb,
    command: &Command,
    prep: WithdrawPrep,
) -> anyhow::Result<i32> {
    use epigraph_db::repos::maintenance_lock;
    let mut session = db
        .session(epigraph_db::visibility::SystemReason::BeliefRecomputation)
        .await?;
    session.assert_privileged().await.map_err(|e| {
        anyhow::anyhow!("the maintenance connection cannot bypass row security: {e}")
    })?;
    let (conn, viewer) = session.split();
    let mut stdout = std::io::stdout();
    match prep {
        WithdrawPrep::Apply { opts, manifest } => {
            let Command::WithdrawClaims { claims_file, .. } = command else {
                unreachable!("an Apply prep comes from withdraw-claims");
            };
            let ids = operator::read_ids_file(claims_file)?;
            if ids.is_empty() {
                anyhow::bail!("no claim ids in {}", claims_file.display());
            }
            if opts.apply
                && !maintenance_lock::try_take(&mut *conn, maintenance_lock::REPLAY_LOCK_KEY)
                    .await?
            {
                if let Some((path, _)) = &manifest {
                    let _ = std::fs::remove_file(path);
                }
                anyhow::bail!(
                    "a cascade replay (replay_deferred_cascades) or another maintenance run holds \
                     its lock; nothing was written. Run again once it has finished"
                );
            }
            let (path, file) = match manifest {
                Some((p, f)) => (Some(p), Some(f)),
                None => (None, None),
            };
            let mut persisted = false;
            let result = withdraw_claims::run(&mut *conn, viewer, &opts, &ids, &mut stdout, |m| {
                let mut file = file.expect("an apply has its manifest file");
                serde_json::to_writer_pretty(&mut file, m)?;
                std::io::Write::write_all(&mut file, b"\n")?;
                file.sync_all()?;
                persisted = true;
                Ok(())
            })
            .await;
            if opts.apply {
                let _ =
                    maintenance_lock::release(&mut *conn, maintenance_lock::REPLAY_LOCK_KEY).await;
            }
            if !persisted {
                if let Some(p) = &path {
                    let _ = std::fs::remove_file(p);
                }
            }
            result?;
            Ok(0)
        }
        WithdrawPrep::Reverse { opts, manifest } => {
            if opts.apply
                && !maintenance_lock::try_take(&mut *conn, maintenance_lock::REPLAY_LOCK_KEY)
                    .await?
            {
                anyhow::bail!(
                    "a cascade replay (replay_deferred_cascades) or another maintenance run holds \
                     its lock; nothing was written. Run again once it has finished"
                );
            }
            let result = withdraw_claims::reverse(
                &mut *conn,
                viewer,
                db.pool(),
                &opts,
                &manifest,
                &mut stdout,
            )
            .await;
            if opts.apply {
                let _ =
                    maintenance_lock::release(&mut *conn, maintenance_lock::REPLAY_LOCK_KEY).await;
            }
            Ok(result?.exit_code())
        }
    }
}

/// `wire-document-factors`' options, checked before connecting, and the belief
/// modes of a run (it or its reversal) that writes beliefs.
async fn document_factors_validate(
    command: &Command,
) -> anyhow::Result<Option<document_factors::Options>> {
    use epigraph_cli::belief_mode_check::{enforce_build_fold_or_exit, enforce_or_exit, RunIntent};
    const BIN: &str = "epigraph-operator wire-document-factors";
    let (opts, writes, skew) = match command {
        Command::WireDocumentFactors {
            out,
            apply,
            confirm_calibration,
            confirm_plan,
            manifest_out,
            reason,
            max_batches,
            lock_timeout,
            statement_timeout,
            allow_mode_skew,
        } => {
            let o = document_factors::Options {
                calibration: document_factors::Calibration::read()?,
                confirm_calibration: confirm_calibration.clone(),
                modes: document_factors::Modes::read(BIN).await,
                apply: *apply,
                confirm_plan: confirm_plan.clone(),
                out: out.clone(),
                manifest_out: manifest_out.clone(),
                reason: reason.clone(),
                max_batches: *max_batches,
                lock_timeout: lock_timeout.clone(),
                statement_timeout: statement_timeout.clone(),
            };
            document_factors::validate(&o)?;
            (Some(o), *apply, *allow_mode_skew)
        }
        Command::ReverseDocumentFactors {
            apply,
            confirm_calibration,
            allow_mode_skew,
            ..
        } => {
            let calibration = document_factors::Calibration::read()?;
            if *apply {
                calibration.confirm(confirm_calibration.as_deref())?;
            }
            (None, *apply, *allow_mode_skew)
        }
        _ => return Ok(None),
    };
    let intent = if writes {
        RunIntent::Writes
    } else {
        RunIntent::WritesNothing
    };
    enforce_or_exit(BIN, intent, skew).await;
    enforce_build_fold_or_exit(BIN, intent);
    Ok(opts)
}

async fn main_inner() -> anyhow::Result<i32> {
    let cli = Cli::parse();
    // Refuse a blank switch reason before any connection is made.
    if let Command::ArmAdminScopes(a) | Command::DisarmAdminScopes(a) = &cli.command {
        admin_scopes::validate_reason(&a.reason)?;
    }
    // Refuse an age floor that could cut off a first authorization, before
    // any connection is made.
    if let Command::SweepDcrClients {
        older_than_hours, ..
    }
    | Command::ListDcrClients { older_than_hours } = &cli.command
    {
        dcr_sweep::validate_age(*older_than_hours)?;
    }
    // reprovision-write-scopes: a blank reason, or an --apply without its
    // count or a new manifest path, before any connection is made.
    let write_scopes_opts = if let Command::ReprovisionWriteScopes {
        reason,
        apply,
        confirm_count,
        manifest_out,
        reverse: false,
        ..
    } = &cli.command
    {
        let o = write_scopes::Options {
            apply: *apply,
            confirm_count: *confirm_count,
            manifest_out: manifest_out.clone(),
            reason: reason.clone(),
        };
        write_scopes::validate(&o)?;
        Some(o)
    } else {
        None
    };
    let reown_clients_opts = if let Command::ReownOauthClients {
        clients_file: Some(file),
        owner: Some(owner),
        reason,
        apply,
        confirm_count,
        confirm_plan,
        manifest_out,
        ..
    } = &cli.command
    {
        let o = reown_oauth_clients::Options {
            clients: operator::read_ids_file(file)?,
            owner: *owner,
            reason: reason.clone(),
            apply: *apply,
            confirm_count: *confirm_count,
            confirm_plan: confirm_plan.clone(),
            manifest_out: manifest_out.clone(),
        };
        reown_oauth_clients::validate(&o)?;
        Some(o)
    } else {
        None
    };
    let retype_agents_opts = if let Command::RetypeAgents {
        agents_file: Some(file),
        to: Some(to),
        reason,
        apply,
        confirm_count,
        confirm_plan,
        manifest_out,
        ..
    } = &cli.command
    {
        let o = retype_agents::Options {
            agents: operator::read_ids_file(file)?,
            to: *to,
            reason: reason.clone(),
            apply: *apply,
            confirm_count: *confirm_count,
            confirm_plan: confirm_plan.clone(),
            manifest_out: manifest_out.clone(),
        };
        retype_agents::validate(&o)?;
        Some(o)
    } else {
        None
    };
    let snapshot_groups_opts = if let Command::BackfillSnapshotGroups {
        list,
        reason,
        apply,
        confirm_count,
        confirm_plan,
        manifest_out,
        allow_group_mismatch,
        allow_unreadable,
    } = &cli.command
    {
        let o = backfill_snapshot_groups::Options {
            entries: backfill_snapshot_groups::read_list(list)?,
            reason: reason.clone(),
            apply: *apply,
            confirm_count: *confirm_count,
            confirm_plan: confirm_plan.clone(),
            manifest_out: manifest_out.clone(),
            allow_group_mismatch: *allow_group_mismatch,
            allow_unreadable: *allow_unreadable,
        };
        o.validate()?;
        Some(o)
    } else {
        None
    };
    // Refuse a non-admin-only scope before any connection is made.
    if let Command::GrantClientScope(a) | Command::RevokeClientScope(a) = &cli.command {
        client_scope::validate_scope(&a.scope)?;
    }
    // The authority scope verbs: any other scope, or a blank reason, before
    // any connection is made.
    if let Command::GrantAuthorityScope(a) | Command::RevokeAuthorityScope(a) = &cli.command {
        authority_scope::validate(&a.scope, &a.reason)?;
    }
    // approve-client: platform:admin, a blank or repeated scope, or a blank
    // reason, before any connection is made.
    if let Command::ApproveClient { scopes, reason, .. } = &cli.command {
        approve_client::validate(scopes, reason)?;
    }
    // delete-frames: a reason outside the purge definer's 1..2000-character
    // bound, before any connection is made (not at the apply's purge).
    if let Command::DeleteFrames { reason, .. } = &cli.command {
        delete_frames::validate_reason(reason)?;
    }
    // factor-audit's options, refused before any connection.
    if let Command::FactorAudit {
        classes,
        unframed_only,
        operator: op,
        manifest_out,
        apply,
        reviewed,
        ruling,
        reason,
        sample,
        lock_timeout,
        statement_timeout,
    } = &cli.command
    {
        factor_audit::validate(&factor_audit::Options {
            classes: factor_audit::parse_classes(classes)?,
            unframed_only: *unframed_only,
            manifest_out: manifest_out.clone(),
            apply: *apply,
            reviewed: reviewed.clone(),
            operator: *op,
            ruling: ruling.clone(),
            reason: reason.clone(),
            sample: *sample,
            lock_timeout: lock_timeout.clone(),
            statement_timeout: statement_timeout.clone(),
        })?;
    }
    // A grant names its window explicitly; refused before any connection.
    let window = if let Command::GrantRole {
        role,
        valid_from,
        valid_to,
        open_ended,
        ..
    } = &cli.command
    {
        Some(custodian::Window::from_flags(
            role,
            *valid_from,
            *valid_to,
            *open_ended,
        )?)
    } else {
        None
    };
    // The relying party, before any connection is made: without it nothing
    // can be verified, and a run that verified nothing must not exit 0.
    let verifier = if let Command::VerifyConfirmations { .. } = &cli.command {
        let rp = epigraph_passkey::RelyingParty::from_env()?.ok_or_else(|| {
            anyhow::anyhow!(
                "verify-confirmations needs {} and {}: the relying party the ceremonies ran \
                 under (the API's values)",
                epigraph_passkey::config::ENV_RP_ID,
                epigraph_passkey::config::ENV_ORIGIN
            )
        })?;
        Some(epigraph_passkey::Verifier::new(rp)?)
    } else {
        None
    };
    if let Command::ReownClaims { batch_size, .. }
    | Command::ReownReverse { batch_size, .. }
    | Command::ReownLinked { batch_size, .. } = &cli.command
    {
        if *batch_size == 0 {
            anyhow::bail!("--batch-size must be at least 1");
        }
    }
    // reown-workflows' options, likewise refused before any connection.
    let reown_wf_opts = if let Command::ReownWorkflows {
        canonical_names_file,
        lineage,
        expect_target_head,
        target_group,
        visibility,
        from_visibility,
        catch_up,
        after_manifest,
        operator: op,
        from_group,
        override_personal_source,
        manifest_out,
        apply,
        confirm_count,
        ruling,
        reason,
        batch_size,
        lock_timeout,
    } = &cli.command
    {
        let o = reown_workflows::Options {
            names_file: canonical_names_file.clone(),
            lineage: lineage.clone(),
            expect_target_head: *expect_target_head,
            target: *target_group,
            operator: *op,
            from_group: *from_group,
            manifest_out: manifest_out.clone(),
            apply: *apply,
            confirm_count: *confirm_count,
            ruling: ruling.clone(),
            reason: reason.clone(),
            visibility: reown_workflows::Visibility::parse(visibility)?,
            catch_up: *catch_up,
            from_private: reown_workflows::parse_from_visibility(from_visibility)?,
            after_manifests: after_manifest.clone(),
            batch_size: *batch_size,
            lock_timeout: lock_timeout.clone(),
            from_seed: false,
            override_personal_source: *override_personal_source,
        };
        reown_workflows::validate(&o)?;
        let names = reown_workflows::read_names(&o)?;
        Some((o, names))
    } else {
        None
    };
    // reown-seed's options, likewise refused before any connection.
    let seed_opts = match &cli.command {
        Command::ReownSeed {
            act:
                ReownSeedAct::Claims {
                    common,
                    batch_size,
                    carry_non_public_for,
                },
        } => {
            let carry = match carry_non_public_for {
                Some(path) => {
                    let ids = operator::read_ids_file(path)?;
                    if ids.is_empty() {
                        anyhow::bail!("no claim ids in {}", path.display());
                    }
                    ids.into_iter().collect()
                }
                None => std::collections::BTreeSet::new(),
            };
            let o = reown_seed::ClaimsOptions {
                operator: common.operator,
                manifest_out: common.manifest_out.clone(),
                apply: common.apply,
                confirm_count: common.confirm_count,
                ruling: common.ruling.clone(),
                reason: common.reason.clone(),
                batch_size: *batch_size,
                lock_timeout: common.lock_timeout.clone(),
                carry,
            };
            reown_seed::validate_claims(&o)?;
            Some((Some(o), None))
        }
        Command::ReownSeed {
            act:
                ReownSeedAct::Workflows {
                    target_group,
                    common,
                    batch_size,
                },
        } => {
            reown_seed::validate_apply(
                common.apply,
                common.confirm_count,
                &common.ruling,
                &common.reason,
            )?;
            let o = reown_workflows::Options {
                names_file: None,
                lineage: None,
                expect_target_head: None,
                target: *target_group,
                operator: common.operator,
                from_group: None,
                manifest_out: common.manifest_out.clone(),
                apply: common.apply,
                confirm_count: common.confirm_count,
                ruling: common.ruling.clone(),
                reason: common.reason.clone(),
                visibility: reown_workflows::Visibility::Keep,
                catch_up: false,
                from_private: false,
                after_manifests: Vec::new(),
                batch_size: *batch_size,
                lock_timeout: common.lock_timeout.clone(),
                from_seed: true,
                override_personal_source: None,
            };
            reown_workflows::validate(&o)?;
            Some((None, Some(o)))
        }
        _ => None,
    };
    // restrict-claims' options, refused before any connection when they cannot
    // describe a valid run (no ruling, reason or confirmed count under --apply).
    let restrict_opts = if let Command::RestrictClaims {
        claims_file,
        target_group,
        operator: op,
        manifest_out,
        apply,
        confirm_count,
        accept_unenforced,
        allow_non_world_owner,
        ruling,
        reason,
        batch_size,
        max_batches,
        lock_timeout,
        sample,
    } = &cli.command
    {
        let o = restrict::Options {
            claims_file: claims_file.clone(),
            target: *target_group,
            operator: *op,
            manifest_out: manifest_out.clone(),
            apply: *apply,
            confirm_count: *confirm_count,
            accept_unenforced: *accept_unenforced,
            allow_non_world_owner: *allow_non_world_owner,
            ruling: ruling.clone(),
            reason: reason.clone(),
            batch_size: *batch_size,
            max_batches: *max_batches,
            lock_timeout: lock_timeout.clone(),
            sample: *sample,
        };
        restrict::validate(&o)?;
        Some(o)
    } else {
        None
    };
    let backfill_opts = if let Command::BackfillIngestMarkers {
        attestation_signers,
        ingest_signers,
        written_before,
        apply,
        confirm_count,
        manifest_out,
        ruling,
        reason,
        no_creation_records,
        batch_size,
        max_batches,
        lock_timeout,
        statement_timeout,
    } = &cli.command
    {
        let o = backfill_markers::Options {
            apply: *apply,
            confirm_count: *confirm_count,
            written_before: *written_before,
            ruling: ruling.clone(),
            reason: reason.clone(),
            manifest_out: manifest_out.clone(),
            attestation_signers: attestation_signers.clone(),
            ingest_signers: ingest_signers.clone(),
            batch_size: *batch_size,
            max_batches: *max_batches,
            lock_timeout: lock_timeout.clone(),
            statement_timeout: statement_timeout.clone(),
            creation_records: !*no_creation_records,
        };
        backfill_markers::validate(&o)?;
        Some(o)
    } else {
        None
    };
    // backfill-evidence-edges' options, likewise refused before any connection.
    let evidence_edges_opts = if let Command::BackfillEvidenceEdges {
        apply,
        confirm_count,
        manifest_out,
        reason,
        batch_size,
        max_batches,
        lock_timeout,
        statement_timeout,
    } = &cli.command
    {
        let o = evidence_edges::Options {
            apply: *apply,
            confirm_count: *confirm_count,
            manifest_out: manifest_out.clone(),
            reason: reason.clone(),
            batch_size: *batch_size,
            max_batches: *max_batches,
            lock_timeout: lock_timeout.clone(),
            statement_timeout: statement_timeout.clone(),
        };
        evidence_edges::validate(&o)?;
        Some(o)
    } else {
        None
    };
    // strip-evidence-passages' options, likewise refused before any connection.
    let evidence_strip_opts = if let Command::StripEvidencePassages {
        apply,
        expect_count,
        confirm_strip,
        manifest_out,
        reason,
        signing_key_file,
        signer,
        bare_signers,
        marker_signers,
        batch_size,
        max_batches,
        lock_timeout,
        statement_timeout,
    } = &cli.command
    {
        let o = evidence_strip::Options {
            apply: *apply,
            expect_count: *expect_count,
            confirm_strip: confirm_strip.clone(),
            manifest_out: manifest_out.clone(),
            reason: reason.clone(),
            signing_key_file: signing_key_file.clone(),
            signer: *signer,
            named: evidence_strip::Named {
                bare: bare_signers.iter().copied().collect(),
                marker: marker_signers.iter().copied().collect(),
            },
            batch_size: *batch_size,
            max_batches: *max_batches,
            lock_timeout: lock_timeout.clone(),
            statement_timeout: statement_timeout.clone(),
        };
        evidence_strip::validate(&o)?;
        Some(o)
    } else {
        None
    };
    // legacy-dedup-residue's and reconcile-hash-agent-duplicates' options,
    // likewise refused before any connection.
    let residue_opts = if let Command::LegacyDedupResidue {
        apply,
        convert_exact,
        confirm_count,
        manifest_out,
        reason,
        acting_agent,
        batch_size,
        limit,
        sample,
        sample_p1,
        lock_timeout,
        statement_timeout,
    } = &cli.command
    {
        let o = legacy_dedup_residue::Options {
            apply: *apply,
            convert_exact: *convert_exact,
            confirm_count: *confirm_count,
            manifest_out: manifest_out.clone(),
            reason: reason.clone(),
            acting_agent: *acting_agent,
            batch_size: *batch_size,
            limit: *limit,
            sample: *sample,
            sample_p1: *sample_p1,
            lock_timeout: lock_timeout.clone(),
            statement_timeout: statement_timeout.clone(),
        };
        legacy_dedup_residue::validate(&o)?;
        Some(o)
    } else {
        None
    };
    let hash_agent_opts = if let Command::ReconcileHashAgentDuplicates {
        apply,
        hold_cross_group: _,
        confirm_count,
        manifest_out,
        reason,
        acting_agent,
        batch_size,
        limit,
        sample,
        statement_timeout,
    } = &cli.command
    {
        let o = hash_agent_duplicates::Options {
            apply: *apply,
            confirm_count: *confirm_count,
            manifest_out: manifest_out.clone(),
            reason: reason.clone(),
            acting_agent: *acting_agent,
            batch_size: *batch_size,
            limit: *limit,
            sample: *sample,
            statement_timeout: statement_timeout.clone(),
        };
        hash_agent_duplicates::validate(&o)?;
        Some(o)
    } else {
        None
    };
    // type-retirements' options, likewise refused before any connection.
    let type_retirements_opts = if let Command::TypeRetirements {
        apply,
        confirm_count,
        manifest_out,
        reason,
        batch_size,
        max_batches,
        lock_timeout,
    } = &cli.command
    {
        let o = type_retirements::Options {
            apply: *apply,
            confirm_count: *confirm_count,
            manifest_out: manifest_out.clone(),
            reason: reason.clone(),
            batch_size: *batch_size,
            max_batches: *max_batches,
            lock_timeout: lock_timeout.clone(),
        };
        type_retirements::validate(&o)?;
        Some(o)
    } else {
        None
    };
    // retract-reciprocal-edges' options, likewise refused before any connection.
    let reciprocal_opts = if let Command::RetractReciprocalEdges {
        relationship,
        apply,
        confirm_count,
        manifest_out,
        reason,
        batch_size,
        lock_timeout,
        statement_timeout,
    } = &cli.command
    {
        let o = reciprocal_edges::Options {
            relationship: relationship.trim().to_lowercase(),
            apply: *apply,
            confirm_count: *confirm_count,
            manifest_out: manifest_out.clone(),
            reason: reason.clone(),
            batch_size: *batch_size,
            lock_timeout: lock_timeout.clone(),
            statement_timeout: statement_timeout.clone(),
        };
        reciprocal_edges::validate(&o)?;
        Some(o)
    } else {
        None
    };
    let repeated_opts = if let Command::RetireRepeatedEdges {
        relationships,
        list_out,
        list,
        apply,
        confirm_count,
        manifest_out,
        reason,
        batch_size,
        lock_timeout,
        statement_timeout,
    } = &cli.command
    {
        let o = repeated_edges::Options {
            relationships: relationships.clone(),
            list_out: list_out.clone(),
            list: list.clone(),
            apply: *apply,
            confirm_count: *confirm_count,
            manifest_out: manifest_out.clone(),
            reason: reason.clone(),
            batch_size: *batch_size,
            lock_timeout: lock_timeout.clone(),
            statement_timeout: statement_timeout.clone(),
        };
        repeated_edges::validate(&o)?;
        Some(o)
    } else {
        None
    };
    // wire-document-factors' options, likewise refused before any connection,
    // and a writing run (either way) only under the server's belief modes.
    let document_factor_opts = document_factors_validate(&cli.command).await?;
    // split-paper's options, likewise refused before any connection.
    let split_opts = if let Command::SplitPaper {
        paper,
        works,
        works_out,
        work_visibility,
        apply,
        confirm_count,
        confirm_tenancy,
        manifest_out,
        reason,
        lock_timeout,
    } = &cli.command
    {
        let o = split_paper::Options {
            paper: *paper,
            works: works.clone(),
            works_out: works_out.clone(),
            work_visibility: *work_visibility,
            apply: *apply,
            confirm_count: *confirm_count,
            confirm_tenancy: confirm_tenancy.clone(),
            manifest_out: manifest_out.clone(),
            reason: reason.clone(),
            lock_timeout: lock_timeout.clone(),
        };
        split_paper::validate(&o)?;
        Some(o)
    } else {
        None
    };
    // merge-papers' options, likewise refused before any connection.
    let merge_opts = if let Command::MergePapers {
        duplicate,
        canonical,
        apply,
        confirm_count,
        manifest_out,
        reason,
        lock_timeout,
    } = &cli.command
    {
        let o = merge_papers::Options {
            duplicate: *duplicate,
            canonical: *canonical,
            apply: *apply,
            confirm_count: *confirm_count,
            manifest_out: manifest_out.clone(),
            reason: reason.clone(),
            lock_timeout: lock_timeout.clone(),
        };
        merge_papers::validate(&o)?;
        Some(o)
    } else {
        None
    };
    // merge-authors' options, likewise refused before any connection.
    let merge_authors_opts = if let Command::MergeAuthors {
        canonical,
        duplicate,
        reason,
        apply,
    } = &cli.command
    {
        let o = merge_authors::Options {
            canonical: *canonical,
            duplicate: *duplicate,
            reason: reason.clone(),
            apply: *apply,
        };
        merge_authors::validate(&o)?;
        Some(o)
    } else {
        None
    };
    // scope-authors' options, likewise.
    let scope_authors_opts = if let Command::ScopeAuthors {
        group,
        limit,
        apply,
        confirm_count,
        confirm_digest,
        manifest_out,
        reason,
        lock_timeout,
    } = &cli.command
    {
        let o = scope_authors::Options {
            confirm_digest: confirm_digest.clone(),
            group: *group,
            limit: *limit,
            apply: *apply,
            confirm_count: *confirm_count,
            manifest_out: manifest_out.clone(),
            reason: reason.clone(),
            lock_timeout: lock_timeout.clone(),
        };
        scope_authors::validate(&o)?;
        Some(o)
    } else {
        None
    };
    // clear-belief-cache's options, refused before any connection.
    let clear_belief_cache_opts = if let Command::ClearBeliefCache {
        claims,
        expect_vacuous,
        allow_open_world_loss,
        apply,
        confirm_count,
        wave_out,
        wave,
        lock_timeout,
    } = &cli.command
    {
        let o = clear_belief_cache::Options {
            claims: operator::read_ids_file(claims)?,
            expect_vacuous: *expect_vacuous,
            allow_open_world_loss: *allow_open_world_loss,
            apply: *apply,
            confirm_count: *confirm_count,
            wave_out: wave_out.clone(),
            wave: wave.clone(),
            lock_timeout: lock_timeout.clone(),
        };
        clear_belief_cache::validate(&o)?;
        Some(o)
    } else {
        None
    };
    // paper-correct's options, likewise refused before any connection.
    let paper_correct_opts = if let Command::PaperCorrect {
        paper,
        doi,
        title,
        journal,
        reason,
        apply,
    } = &cli.command
    {
        let o = paper_correct::Options {
            paper: *paper,
            doi: doi.clone(),
            title: title.clone(),
            journal: journal.clone(),
            reason: reason.clone(),
            apply: *apply,
        };
        paper_correct::validate(&o)?;
        Some(o)
    } else {
        None
    };
    // frame-belief-profile's options and object, refused before any
    // connection.
    let frame_belief_profile_opts = if let Command::FrameBeliefProfile {
        act:
            FrameBeliefProfileAct::Set {
                frame,
                json,
                file,
                reason,
                apply,
                confirm_count,
            },
    } = &cli.command
    {
        let o = frame_belief_profile::Options {
            frame: *frame,
            overrides: frame_belief_profile::read_overrides(json.as_deref(), file.as_deref())?,
            reason: reason.clone(),
            apply: *apply,
            confirm_count: *confirm_count,
        };
        frame_belief_profile::validate(&o)?;
        Some(o)
    } else {
        None
    };
    // regroup-claims' options, likewise refused before any connection.
    let regroup_opts = if let Command::RegroupClaims {
        claims_file,
        source_group,
        target_group,
        operator: op,
        manifest_out,
        apply,
        confirm_count,
        ruling,
        reason,
        batch_size,
        lock_timeout,
        sample,
        refuse_irreversible,
    } = &cli.command
    {
        let o = regroup::Options {
            claims_file: claims_file.clone(),
            source: *source_group,
            target: *target_group,
            operator: *op,
            manifest_out: manifest_out.clone(),
            apply: *apply,
            confirm_count: *confirm_count,
            ruling: ruling.clone(),
            reason: reason.clone(),
            batch_size: *batch_size,
            lock_timeout: lock_timeout.clone(),
            sample: *sample,
            refuse_irreversible: *refuse_irreversible,
        };
        regroup::validate(&o)?;
        Some(o)
    } else {
        None
    };
    // The role vocabulary, before any connection: a typo is refused by this
    // tool with the valid values, not by the table's CHECK.
    let system_role = if let Command::RegisterSystemAgent { role, .. } = &cli.command {
        Some(system_agent::parse_role(role)?)
    } else {
        None
    };
    // Team-group arguments, refused before any connection.
    match &cli.command {
        Command::CreateGroup {
            kind, name, reason, ..
        } => {
            team_group::validate_kind(kind)?;
            team_group::validate_text("--name", name)?;
            team_group::validate_text("--reason", reason)?;
        }
        Command::GroupMember { action } => {
            let (target, role) = match action {
                GroupMemberAction::Add { target, role }
                | GroupMemberAction::SetRole { target, role } => (target, Some(role)),
                GroupMemberAction::Remove { target } => (target, None),
            };
            if let Some(role) = role {
                team_group::validate_role(role)?;
            }
            team_group::validate_text("--reason", &target.reason)?;
        }
        Command::DefineGroupRole {
            key,
            description,
            member_role,
            include_agents,
            agent_mode,
            reason,
            ..
        } => {
            group_role::validate_key("--key", key)?;
            group_role::validate_member_role(member_role)?;
            group_role::agent_mode(*include_agents, agent_mode.as_deref())?;
            team_group::validate_text("--description", description)?;
            team_group::validate_text("--reason", reason)?;
        }
        Command::BindGroupRole {
            role,
            member_role,
            include_agents,
            agent_mode,
            reason,
            ..
        } => {
            group_role::validate_key("--role", role)?;
            group_role::validate_member_role(member_role)?;
            group_role::agent_mode(*include_agents, agent_mode.as_deref())?;
            team_group::validate_text("--reason", reason)?;
        }
        Command::EndGroupRoleBinding { reason, .. } => {
            team_group::validate_text("--reason", reason)?;
        }
        Command::RoleAttach {
            role,
            valid_from,
            valid_to,
            reason,
            ..
        } => {
            role_agent::validate(role, reason, *valid_from, *valid_to)?;
        }
        Command::RoleDetach { role, reason, .. } => {
            role_agent::validate(role, reason, None, None)?;
        }
        _ => {}
    }
    if let Command::AgentScopes { act } = &cli.command {
        act.validate()?;
    }
    // withdraw-claims / withdraw-claims-reverse: refused before any connection,
    // and a writing run checks its belief modes against the API's first (the
    // holders' repair folds belief).
    let withdraw = withdraw_validate(&cli.command).await?;
    let db = operator::connect().await?;
    eprintln!(
        "epigraph-operator: connected as {} (member of epigraph_maintenance)",
        db.session_user
    );
    if let Some(w) = withdraw {
        return run_withdraw(&db, &cli.command, w).await;
    }
    let mut conn = db.pool().acquire().await?;
    let mut stdout = std::io::stdout();
    match cli.command {
        Command::GrantRole {
            role,
            holder,
            granted_by,
            reason,
            act,
            apply,
            ..
        } => {
            let window = window.expect("validated above");
            if let Some(act) = act {
                let Some(grantor) = granted_by else {
                    eprintln!(
                        "epigraph-operator: REFUSED: a grant on a confirmed act names its \
                         grantor: --granted-by <the act's proposer>. Nothing was changed."
                    );
                    return Ok(1);
                };
                let args = custodian::grant_act_args(&role, holder, window, &reason);
                if let Some(why) = custodian::act_refusal(
                    &mut conn,
                    act,
                    epigraph_db::admin_act::ROLE_GRANT,
                    &args,
                    Some(grantor),
                )
                .await?
                {
                    eprintln!("epigraph-operator: REFUSED: {why}. Nothing was changed.");
                    return Ok(1);
                }
            }
            let row = custodian::grant(
                &mut conn, &role, holder, window, granted_by, &reason, act, apply,
            )
            .await?;
            println!(
                "{}GRANTED\t{}{}",
                if apply { "" } else { "WOULD BE " },
                custodian::describe(&row),
                act.map_or_else(String::new, |a| format!("\tact={a}"))
            );
            if !apply {
                println!(
                    "DRY RUN: the grant, its audit row and its graph projection were rolled back."
                );
            }
            Ok(0)
        }
        Command::EndRoleAssignment {
            assignment,
            reason,
            act,
            apply,
        } => {
            if let Some(act) = act {
                let args = custodian::end_act_args(assignment, &reason);
                if let Some(why) = custodian::act_refusal(
                    &mut conn,
                    act,
                    epigraph_db::admin_act::ROLE_END,
                    &args,
                    None,
                )
                .await?
                {
                    eprintln!("epigraph-operator: REFUSED: {why}. Nothing was changed.");
                    return Ok(1);
                }
            }
            let (ended, row) = custodian::end(&mut conn, assignment, &reason, act, apply).await?;
            println!(
                "{}{}\t{}{}",
                if apply || !ended { "" } else { "WOULD BE " },
                if ended { "ENDED" } else { "ALREADY-ENDED" },
                custodian::describe(&row),
                act.map_or_else(String::new, |a| format!("\tact={a}"))
            );
            if !apply {
                println!("DRY RUN: the end and its audit row were rolled back.");
            }
            Ok(0)
        }
        Command::CustodialSupersede {
            claim,
            content,
            content_file,
            truth,
            assignment,
            actor,
            reason,
            allow_owned,
            act,
            apply,
        } => {
            let content = match (content, content_file) {
                (Some(c), None) => c,
                (None, Some(f)) => std::fs::read_to_string(&f)
                    .map_err(|e| anyhow::anyhow!("reading {}: {e}", f.display()))?,
                _ => anyhow::bail!("exactly one of --content / --content-file"),
            };
            let req = custodian::SupersedeRequest {
                claim,
                content,
                truth,
                assignment,
                actor,
                reason,
                allow_owned,
                act,
                apply,
            };
            // The act and the successor's embedding run on one maintenance
            // session: the embedding is stored through its bypass viewer.
            // The verb's plain connection is returned first, so the session
            // is the only one this verb holds (the pool allows two).
            drop(conn);
            let mut session = db
                .session(epigraph_db::visibility::SystemReason::EmbeddingBackfill)
                .await?;
            let (mconn, viewer) = session.split();
            let embedder = epigraph_cli::embedding_service();
            match custodian::custodial_supersede(mconn, viewer, embedder.as_deref(), &req).await? {
                custodian::SupersedeOutcome::Done(r) => {
                    println!(
                        "{}SUPERSEDED\told={}\tnew={}\tauthor={}\tpredecessor_author={}\t\
                         owner={}\tcascade_deferral={}\tcustodial_act={}\tassignment={assignment}\t\
                         actor={actor}{}\tembedded={}",
                        if r.applied { "" } else { "WOULD BE " },
                        r.old,
                        r.new,
                        r.author,
                        r.predecessor_author,
                        r.owner,
                        r.cascade_deferral,
                        r.act_event,
                        r.admin_act
                            .map_or_else(String::new, |a| format!("\tact={a}")),
                        r.embedded
                    );
                    if r.applied {
                        println!(
                            "NOTE: the edge migration and the belief cascade run from the \
                             cascade deferral, in the next replay_deferred_cascades run."
                        );
                        if !r.embedded {
                            println!(
                                "NOTE: the successor was not embedded (no OPENAI_API_KEY, or the \
                                 provider failed); it is a live_missing row until the next \
                                 embedding backfill."
                            );
                        }
                    } else {
                        println!(
                            "DRY RUN: the supersede, its cascade deferral and its audit row were \
                             rolled back."
                        );
                    }
                    Ok(0)
                }
                custodian::SupersedeOutcome::Refused(why) => {
                    eprintln!("epigraph-operator: REFUSED: {why}");
                    Ok(1)
                }
                custodian::SupersedeOutcome::Invariant(why) => {
                    eprintln!("epigraph-operator: INVARIANT VIOLATED: {why}");
                    Ok(2)
                }
            }
        }
        Command::PasskeyEnroll {
            person,
            reason,
            label,
            act,
            apply,
        } => {
            if let Some(act) = act {
                let args = passkey::register_act_args(person, label.as_deref(), &reason);
                if let Some(why) = custodian::act_refusal(
                    &mut conn,
                    act,
                    epigraph_db::admin_act::PASSKEY_REGISTER,
                    &args,
                    Some(person),
                )
                .await?
                {
                    eprintln!("epigraph-operator: REFUSED: {why}. Nothing was changed.");
                    return Ok(1);
                }
            }
            let row =
                passkey::enroll(&mut conn, person, &reason, label.as_deref(), act, apply).await?;
            println!(
                "{}ENROLLED\t{}",
                if apply { "" } else { "WOULD BE " },
                passkey::describe_enrollment(&row)
            );
            if apply {
                println!(
                    "Open the ceremony path under the deployment's public base URL, on the device \
                     that holds the authenticator, before {}.",
                    row.expires_at.to_rfc3339()
                );
            } else {
                println!(
                    "DRY RUN: the ticket and its audit row were rolled back; the ceremony path \
                     above is not live."
                );
            }
            Ok(0)
        }
        Command::ListPasskeys {
            person,
            include_revoked,
        } => {
            let rows =
                epigraph_db::PasskeyRepository::list(&mut conn, person, include_revoked).await?;
            if rows.is_empty() {
                println!("no passkeys");
            }
            for row in &rows {
                println!("{}", passkey::describe(row));
            }
            Ok(0)
        }
        Command::RevokePasskey {
            id,
            reason,
            compromised: true,
            apply,
        } => {
            let reached = passkey::revoke_compromised(&mut conn, id, &reason, apply).await?;
            println!("MODE compromised\tpasskey={id}\treached={}", reached.len());
            for (hit, row) in &reached {
                println!(
                    "{}{}\tdepth={}\t{}",
                    if apply || !hit.revoked_now {
                        ""
                    } else {
                        "WOULD BE "
                    },
                    if hit.revoked_now {
                        "REVOKED"
                    } else {
                        "ALREADY-REVOKED"
                    },
                    hit.lineage_depth,
                    passkey::describe(row)
                );
            }
            if !apply {
                println!("DRY RUN: every revoke and its audit row were rolled back.");
            }
            Ok(0)
        }
        Command::RevokePasskey {
            id,
            reason,
            compromised: false,
            apply,
        } => {
            let (revoked, row) = passkey::revoke(&mut conn, id, &reason, apply).await?;
            println!(
                "{}{}\t{}",
                if apply || !revoked { "" } else { "WOULD BE " },
                if revoked {
                    "REVOKED"
                } else {
                    "ALREADY-REVOKED"
                },
                passkey::describe(&row)
            );
            if !apply {
                println!("DRY RUN: the revoke and its audit row were rolled back.");
            }
            Ok(0)
        }
        Command::EndElevation {
            session,
            person,
            reason,
            apply,
        } => {
            let target = match (session, person) {
                (Some(id), _) => elevation::Target::Session(id),
                (None, Some(p)) => elevation::Target::Person(p),
                (None, None) => unreachable!("clap requires --session or --person"),
            };
            let outcomes = elevation::end(&mut conn, target, &reason, apply).await?;
            if outcomes.is_empty() {
                println!("NOT-LIVE\tno un-ended session");
            }
            for (session, ended) in &outcomes {
                println!(
                    "{}{}\t{session}",
                    if apply || !ended { "" } else { "WOULD BE " },
                    if *ended { "ENDED" } else { "NOT-LIVE" },
                );
            }
            if !apply {
                println!("DRY RUN: the end and its audit rows were rolled back.");
            }
            Ok(0)
        }
        Command::ListElevations { person, live } => {
            let rows = elevation::list(&mut conn, person, live).await?;
            if rows.is_empty() {
                println!("no elevation sessions");
            }
            for row in &rows {
                println!("{}", elevation::describe(row));
            }
            Ok(0)
        }
        Command::VerifyConfirmations { since, json } => {
            let verifier = verifier.expect("built above for this command");
            let mut report = confirmations::verify(&mut conn, &verifier, since).await?;
            report.recorded = confirmations::record(&mut conn, &report.findings).await?;
            if json {
                println!("{}", serde_json::to_string(&report)?);
            } else {
                for f in &report.findings {
                    println!("{}", confirmations::describe(f));
                }
                println!("{}", confirmations::summary(&report));
            }
            Ok(if report.findings.is_empty() { 0 } else { 2 })
        }
        Command::ListRoleAssignments {
            role,
            include_ended,
        } => {
            let rows = epigraph_db::RoleAssignmentRepository::list(
                &mut conn,
                role.as_deref(),
                include_ended,
            )
            .await?;
            if rows.is_empty() {
                println!("no role assignments");
            }
            for row in &rows {
                println!("{}", custodian::describe(row));
            }
            Ok(0)
        }
        Command::RegisterHumanOperator {
            agent,
            client,
            reason,
            apply,
        } => {
            let now = human::register(&mut conn, agent, client, &reason, apply).await?;
            println!(
                "{}{}\tagent={agent}\tclient={client}",
                if apply { "" } else { "WOULD BE " },
                if now {
                    "REGISTERED"
                } else {
                    "ALREADY-REGISTERED"
                }
            );
            if !apply {
                println!("DRY RUN: the registration and its audit row were rolled back.");
            }
            Ok(0)
        }
        Command::CreateGroup {
            kind: _,
            name,
            admin,
            reason,
            apply,
        } => {
            let group = team_group::create(&mut conn, &name, admin, &reason, apply).await?;
            println!(
                "{}CREATED\tgroup={group}\tkind={}\tname={}\tadmin={admin}",
                if apply { "" } else { "WOULD BE " },
                team_group::KIND_TEAM,
                name.trim()
            );
            if !apply {
                println!(
                    "DRY RUN: the group, its admin membership and its audit row were rolled back \
                     (the id above is not kept)."
                );
            }
            Ok(0)
        }
        Command::DefineGroupRole {
            key,
            description,
            group,
            member_role,
            include_agents,
            agent_mode,
            reason,
            apply,
        } => {
            let mode = group_role::agent_mode(include_agents, agent_mode.as_deref())?;
            let binding = group_role::define(
                &mut conn,
                &key,
                &description,
                group,
                &member_role,
                mode,
                &reason,
                apply,
            )
            .await?;
            println!(
                "{}DEFINED\trole={key}",
                if apply { "" } else { "WOULD BE " }
            );
            println!(
                "{}BOUND\tbinding={binding}\trole={key}\tgroup={group}\tmember_role={member_role}\t\
                 include_agents={}\tagent_mode={mode}",
                if apply { "" } else { "WOULD BE " },
                mode == "registered_agents"
            );
            if !apply {
                println!(
                    "DRY RUN: the role, its graph node, the binding and its audit row were rolled \
                     back (the id above is not kept)."
                );
            }
            Ok(0)
        }
        Command::BindGroupRole {
            role,
            group,
            member_role,
            include_agents,
            agent_mode,
            reason,
            apply,
        } => {
            let mode = group_role::agent_mode(include_agents, agent_mode.as_deref())?;
            let binding =
                group_role::bind(&mut conn, &role, group, &member_role, mode, &reason, apply)
                    .await?;
            println!(
                "{}BOUND\tbinding={binding}\trole={role}\tgroup={group}\tmember_role={member_role}\t\
                 include_agents={}\tagent_mode={mode}",
                if apply { "" } else { "WOULD BE " },
                mode == "registered_agents"
            );
            if !apply {
                println!("DRY RUN: the binding and its audit row were rolled back.");
            }
            Ok(0)
        }
        Command::EndGroupRoleBinding {
            binding,
            reason,
            apply,
        } => {
            let ended = group_role::end(&mut conn, binding, &reason, apply).await?;
            if ended {
                println!(
                    "{}ENDED\tbinding={binding}",
                    if apply { "" } else { "WOULD BE " }
                );
                if !apply {
                    println!("DRY RUN: the end and its audit row were rolled back.");
                }
            } else {
                println!("ALREADY-ENDED\tbinding={binding}\t(or no such binding; nothing changed)");
            }
            Ok(0)
        }
        Command::RoleAttach {
            role,
            agent,
            valid_from,
            valid_to,
            reason,
            apply,
        } => {
            let o = role_agent::attach(
                &mut conn, &role, agent, valid_from, valid_to, &reason, apply,
            )
            .await?;
            for l in role_agent::describe_attach(&role, agent, &o) {
                println!("{l}");
            }
            Ok(0)
        }
        Command::RoleDetach {
            role,
            agent,
            reason,
            apply,
        } => {
            let o = role_agent::detach(&mut conn, &role, agent, &reason, apply).await?;
            for l in role_agent::describe_detach(&role, agent, &o) {
                println!("{l}");
            }
            Ok(0)
        }
        Command::GroupRoster { group, at } => {
            let rows = group_role::roster(&mut conn, group, at).await?;
            for row in &rows {
                println!(
                    "MEMBER\tagent={}\trole={}\tholder={}",
                    row.agent, row.role, row.holder
                );
            }
            let direct = group_role::direct_members(&mut conn, group, at).await?;
            for row in &direct {
                println!(
                    "DIRECT\tagent={}\trole={}\tjoined_at={}",
                    row.agent,
                    row.role,
                    row.joined_at.to_rfc3339()
                );
            }
            println!(
                "members={}\tgroup={group}\tat={}\tdirect={}",
                rows.len(),
                at.map_or_else(|| "now".to_string(), |t| t.to_rfc3339()),
                direct.len()
            );
            Ok(0)
        }
        Command::GroupMember { action } => {
            let prefix = |apply: bool| if apply { "" } else { "WOULD BE " };
            match action {
                GroupMemberAction::Add { target, role } => {
                    let act = team_group::add(
                        &mut conn,
                        target.group,
                        target.agent,
                        &role,
                        &target.reason,
                        target.apply,
                    )
                    .await?;
                    if act.applied {
                        println!(
                            "{}ADDED\tgroup={}\tagent={}\trole={role}\tmembership={}",
                            prefix(target.apply),
                            target.group,
                            target.agent,
                            act.membership.map_or_else(String::new, |m| m.to_string())
                        );
                    } else {
                        println!(
                            "ALREADY-MEMBER\tgroup={}\tagent={}\trole={role}",
                            target.group, target.agent
                        );
                    }
                    if !target.apply {
                        println!("DRY RUN: the membership and its audit row were rolled back.");
                    }
                    Ok(0)
                }
                GroupMemberAction::SetRole { target, role } => {
                    let act = team_group::set_role(
                        &mut conn,
                        target.group,
                        target.agent,
                        &role,
                        &target.reason,
                        target.apply,
                    )
                    .await?;
                    println!(
                        "{}{}\tgroup={}\tagent={}\tprior_role={}\trole={role}",
                        if act.applied {
                            prefix(target.apply)
                        } else {
                            ""
                        },
                        if act.applied { "ROLE-SET" } else { "UNCHANGED" },
                        target.group,
                        target.agent,
                        act.prior_role.as_deref().unwrap_or("")
                    );
                    if !target.apply {
                        println!("DRY RUN: the role change and its audit row were rolled back.");
                    }
                    Ok(0)
                }
                GroupMemberAction::Remove { target } => {
                    let act = team_group::remove(
                        &mut conn,
                        target.group,
                        target.agent,
                        &target.reason,
                        target.apply,
                    )
                    .await?;
                    if !act.applied {
                        println!(
                            "NOT-A-MEMBER\tgroup={}\tagent={}",
                            target.group, target.agent
                        );
                        eprintln!(
                            "epigraph-operator: agent {} is not a live member of group {}; \
                             nothing was revoked",
                            target.agent, target.group
                        );
                        return Ok(1);
                    }
                    println!(
                        "{}REMOVED\tgroup={}\tagent={}\tprior_role={}\tmembership={}",
                        prefix(target.apply),
                        target.group,
                        target.agent,
                        act.prior_role.as_deref().unwrap_or(""),
                        act.membership.map_or_else(String::new, |m| m.to_string())
                    );
                    if !target.apply {
                        println!(
                            "DRY RUN: the revoke and its audit row were rolled back (a removal \
                             keeps the row, revoked)."
                        );
                    }
                    Ok(0)
                }
            }
        }
        Command::RegisterSystemAgent {
            role: _,
            agent,
            create_agent,
            display_name,
            reason,
            apply,
            key_not_legacy_ok,
        } => {
            let role = system_role.expect("parsed above for this command");
            if create_agent {
                let (id, outcome) = system_agent::create_and_register(
                    &mut conn,
                    role,
                    &display_name,
                    &reason,
                    apply,
                )
                .await?;
                println!(
                    "{}{}\trole={role}\tagent={id}",
                    if apply { "" } else { "WOULD BE " },
                    match outcome {
                        system_agent::Outcome::Registered => "CREATED-AND-REGISTERED",
                        system_agent::Outcome::AlreadyRegistered => "ALREADY-REGISTERED",
                    }
                );
                if !apply {
                    println!(
                        "DRY RUN: the new agent, its registration and the audit row were rolled \
                         back (an --apply run creates a different id)."
                    );
                }
                return Ok(0);
            }
            let Some(agent) = agent else {
                anyhow::bail!("give --agent <uuid> or --create-agent; nothing was registered");
            };
            let Some(identity) = system_agent::identity(&mut conn, role, agent).await? else {
                anyhow::bail!("agent {agent} does not exist; nothing was registered");
            };
            for line in system_agent::describe_identity(&identity) {
                println!("{line}");
            }
            let outcome = system_agent::register(
                &mut conn,
                role,
                &identity,
                &reason,
                apply,
                key_not_legacy_ok,
            )
            .await?;
            println!(
                "{}{}\trole={role}\tagent={agent}",
                if apply { "" } else { "WOULD BE " },
                match outcome {
                    system_agent::Outcome::Registered => "REGISTERED",
                    system_agent::Outcome::AlreadyRegistered => "ALREADY-REGISTERED",
                }
            );
            if !apply {
                println!("DRY RUN: the registration and its audit row were rolled back.");
            }
            Ok(0)
        }
        Command::RevokeHumanOperator {
            agent,
            reason,
            apply,
        } => {
            let now = human::revoke(&mut conn, agent, &reason, apply).await?;
            println!(
                "{}{}\tagent={agent}",
                if apply { "" } else { "WOULD BE " },
                if now { "REVOKED" } else { "NOT-REGISTERED" }
            );
            if !apply {
                println!("DRY RUN: the revocation and its audit row were rolled back.");
            }
            Ok(0)
        }
        Command::SetDefaultGroup {
            operator,
            agents,
            group,
            private,
            clear: _,
            apply,
        } => {
            let setting = match (group, private) {
                (Some(g), _) => epigraph_db::DefaultGroupSetting::Team(g),
                (None, true) => epigraph_db::DefaultGroupSetting::Private,
                (None, false) => epigraph_db::DefaultGroupSetting::Clear,
            };
            let outcome = default_group::run(&mut conn, operator, &agents, setting, apply).await?;
            for line in default_group::describe(operator, &outcome, apply) {
                println!("{line}");
            }
            if !apply && outcome.exit_code() == 0 {
                println!("DRY RUN: every change and its audit row were rolled back.");
            }
            Ok(outcome.exit_code())
        }
        Command::Privatization { action } => match action {
            PrivatizationAction::Abort { plan } | PrivatizationAction::Revert { plan, .. }
                if plan.reason.trim().is_empty() =>
            {
                anyhow::bail!("--reason must not be blank (plan {})", plan.plan)
            }
            PrivatizationAction::Abort { plan } => {
                let actor = privatization::Actor {
                    agent: plan.actor,
                    assignment: plan.assignment,
                    reason: plan.reason,
                };
                let outcome =
                    privatization::abort(&mut conn, plan.plan, &actor, plan.apply).await?;
                println!(
                    "{}",
                    privatization::describe(plan.plan, &outcome, plan.apply)
                );
                if !plan.apply && matches!(outcome, privatization::Outcome::Aborted { .. }) {
                    println!(
                        "DRY RUN: the abort, its audit row and the custodial act were rolled back."
                    );
                }
                Ok(outcome.exit_code())
            }
            PrivatizationAction::Revert { plan, plan_digest } => {
                let actor = privatization::Actor {
                    agent: plan.actor,
                    assignment: plan.assignment,
                    reason: plan.reason,
                };
                let outcome = privatization::revert(
                    &mut conn,
                    plan.plan,
                    &actor,
                    plan_digest.as_deref(),
                    plan.apply,
                )
                .await?;
                println!(
                    "{}",
                    privatization::describe(plan.plan, &outcome, plan.apply)
                );
                if !plan.apply && outcome.exit_code() == 0 {
                    println!(
                        "DRY RUN: the dispatch event, the state flip, the audit row, the job \
                             and the custodial act were rolled back."
                    );
                }
                Ok(outcome.exit_code())
            }
            PrivatizationAction::PurgeSealedCentroids { reason, apply } => {
                let found =
                    privatization::purge_sealed_centroids(&mut conn, apply, &reason).await?;
                for k in &found.clusters {
                    println!(
                        "{}SEALED-MEMBER-CLUSTER\trun={}\tcluster={}\tcentroids={}\tclaim_clusters={}",
                        if apply { "DELETED " } else { "" },
                        k.cluster_run_id,
                        k.cluster_id,
                        k.centroids,
                        k.memberships
                    );
                }
                let (centroids, memberships) = found.totals();
                println!(
                    "{} {centroids} cluster centroid row(s) and {memberships} claim_clusters row(s) \
                     of {} cluster(s) with a sealed member",
                    if apply { "deleted" } else { "DRY RUN: found" },
                    found.clusters.len()
                );
                for c in &found.above_members {
                    println!(
                        "{}CENTROID-ABOVE-ITS-MEMBERS\trun={}\tcluster={}\tclaim_count={}",
                        if apply { "DELETED " } else { "" },
                        c.cluster_run_id,
                        c.cluster_id,
                        c.claim_count
                    );
                }
                println!(
                    "{} {} other cluster centroid row(s) with fewer members than claim_count, or \
                     none",
                    if apply { "deleted" } else { "DRY RUN: found" },
                    found.above_members.len()
                );
                println!(
                    "{} {} stored cluster label(s) of runs that hold a sealed claim, and {} whose \
                     source members cannot be told",
                    if apply { "replaced" } else { "DRY RUN: found" },
                    found.labels.labels.len(),
                    found.labels.untraced_labels.len()
                );
                Ok(0)
            }
            PrivatizationAction::ClearSealedMapRows { reason, apply } => {
                let rows = privatization::clear_sealed_map_rows(&mut conn, apply, &reason).await?;
                let done = if apply { "REPLACED " } else { "" };
                for (kind, labels) in [
                    ("SEALED-MEMBER-LABEL", &rows.labels),
                    ("UNTRACED-LABEL", &rows.untraced_labels),
                ] {
                    for (run, cluster) in labels {
                        println!("{done}{kind}\trun={run}\tcluster={cluster}");
                    }
                }
                for id in &rows.neighborhoods {
                    println!("{done}SEALED-MEMBER-NEIGHBORHOOD-LABEL\tneighborhood={id}");
                }
                let verb = if apply { "cleared" } else { "DRY RUN: found" };
                println!("{verb} {} cluster label(s)", rows.labels.len());
                println!(
                    "{verb} {} cluster label(s) whose source members cannot be told",
                    rows.untraced_labels.len()
                );
                println!("{verb} {} neighborhood label(s)", rows.neighborhoods.len());
                for (table, n) in &rows.memberships {
                    println!("{verb} {n} {table} row(s)");
                }
                println!("{verb} {} Atlas document(s)", rows.atlas_levels);
                Ok(0)
            }
        },
        Command::RetireLink {
            agent,
            reason,
            revoke_membership,
            apply,
        } => {
            let outcome =
                retire_link::run(&mut conn, agent, &reason, revoke_membership, apply).await?;
            println!("{}", retire_link::describe(agent, &outcome, apply));
            if !apply && outcome.exit_code() == 0 {
                println!("DRY RUN: the retire and its audit row were rolled back.");
            }
            Ok(outcome.exit_code())
        }
        Command::RestoreRoleSuccessor {
            role,
            root,
            successor,
            valid_to,
            reason,
            apply,
        } => {
            let steps =
                role_restore::run(&mut conn, &role, root, successor, valid_to, &reason, apply)
                    .await?;
            println!("{}", role_restore::describe(&steps, apply));
            if !apply {
                println!("DRY RUN: every attach, detach and audit row was rolled back.");
            }
            Ok(0)
        }
        Command::ApproveClient {
            client,
            client_id,
            scopes,
            approved_by,
            owner,
            reason,
            apply,
        } => {
            let which = match (client, client_id) {
                (Some(id), None) => approve_client::ClientRef::Row(id),
                (None, Some(s)) => approve_client::ClientRef::ClientId(s),
                _ => unreachable!("clap requires exactly one of --client / --client-id"),
            };
            let who = client_scope::Operator::of_this_process(db.session_user.clone());
            let outcome = approve_client::run(
                &mut conn,
                &which,
                &scopes,
                approved_by,
                owner,
                &reason,
                apply,
                &who,
            )
            .await?;
            for line in approve_client::describe(&outcome) {
                println!("{line}");
            }
            Ok(0)
        }
        cmd @ (Command::SuspendClient(_) | Command::RevokeClient(_)) => {
            let (act, a) = match cmd {
                Command::SuspendClient(a) => (client_status::StatusAct::Suspend, a),
                Command::RevokeClient(a) => (client_status::StatusAct::Revoke, a),
                _ => unreachable!("matched above"),
            };
            let who = client_scope::Operator::of_this_process(db.session_user.clone());
            let outcome =
                client_status::run(&mut conn, act, a.client, &a.reason, a.apply, &who).await?;
            for line in client_status::describe(&outcome) {
                println!("{line}");
            }
            Ok(0)
        }
        Command::AllowAuthorBindingClient {
            client,
            operator: op,
            reason,
            revoke_foreign_writes,
            apply,
        } => {
            let outcome =
                binding_client::allow(&mut conn, client, op, &reason, revoke_foreign_writes, apply)
                    .await?;
            for line in binding_client::describe(&outcome, apply) {
                println!("{line}");
            }
            if !apply {
                println!("DRY RUN: the allowance and its audit row were rolled back.");
            }
            Ok(if outcome.effective() { 0 } else { 3 })
        }
        Command::RevokeAuthorBindingClient {
            client,
            reason,
            apply,
        } => {
            let outcome = binding_client::revoke(&mut conn, client, &reason, apply).await?;
            println!(
                "{}",
                binding_client::describe_revoke(client, &outcome, apply)
            );
            if !apply {
                println!("DRY RUN: the revocation and its audit row were rolled back.");
            }
            Ok(if outcome == binding_client::RevokeOutcome::NotAllowed {
                1
            } else {
                0
            })
        }
        Command::RegisterTeamAuthorityReader {
            client,
            reason,
            apply,
        } => {
            let outcome =
                team_authority_reader::register(&mut conn, client, &reason, apply).await?;
            println!("{}", team_authority_reader::describe(&outcome, apply));
            if !apply {
                println!("DRY RUN: the registration and its audit row were rolled back.");
            }
            Ok(0)
        }
        Command::RevokeTeamAuthorityReader {
            client,
            reason,
            apply,
        } => {
            let outcome = team_authority_reader::revoke(&mut conn, client, &reason, apply).await?;
            println!(
                "{}",
                team_authority_reader::describe_revoke(client, &outcome, apply)
            );
            if !apply {
                println!("DRY RUN: the revocation and its audit row were rolled back.");
            }
            Ok(
                if outcome == team_authority_reader::RevokeOutcome::NotRegistered {
                    1
                } else {
                    0
                },
            )
        }
        Command::Link {
            agent,
            agent_model,
            agent_system_prompt_hash,
            identity_pubkey,
            operator: op,
            revoke_foreign_writes,
            apply,
        } => {
            let spec = bind::AgentSpec::from_flags(
                agent,
                agent_model,
                agent_system_prompt_hash,
                identity_pubkey,
            )?;
            let outcome = bind::run(
                db.pool(),
                &mut conn,
                &spec,
                op,
                revoke_foreign_writes,
                apply,
            )
            .await?;
            println!("{}", bind::describe(&outcome, op, apply));
            for line in bind::describe_foreign(&outcome, apply) {
                println!("{line}");
            }
            if !apply {
                println!("DRY RUN: the link above ran and was rolled back.");
            }
            Ok(if outcome.link.link_live { 0 } else { 3 })
        }
        Command::ArmOperatorBinding {
            recent_days,
            allow_unbound_writers,
            apply,
        } => {
            let report = arm::run(&mut conn, recent_days, apply, allow_unbound_writers).await?;
            for line in arm::describe(&report, recent_days, apply) {
                println!("{line}");
            }
            Ok(if report.refused { 1 } else { 0 })
        }
        Command::LinkLegacyAuthors {
            operator: op,
            exclude_agents_file,
            quiet_days,
            no_quiet_window,
            apply,
        } => {
            if !no_quiet_window && quiet_days <= 0 {
                anyhow::bail!("--quiet-days must be at least 1 (or pass --no-quiet-window)");
            }
            let mut exclude = match exclude_agents_file {
                Some(f) => operator::read_ids_file(&f)?,
                None => Vec::new(),
            };
            let system_agents = legacy::registered_system_agents(&mut conn).await?;
            for id in legacy::exclude_system_agents(&mut exclude, &system_agents) {
                println!(
                    "AUTO-EXCLUDED\t{id}\tregistered system agent (migration 148: a retired \
                     link would leave it unbindable)"
                );
            }
            let opts = legacy::Options {
                operator: op,
                exclude,
                quiet_since: (!no_quiet_window)
                    .then(|| chrono::Utc::now() - chrono::Duration::days(quiet_days)),
                apply,
            };
            let rows = legacy::run(&mut conn, &opts).await?;
            for line in legacy::describe(&rows, &opts) {
                println!("{line}");
            }
            Ok(0)
        }
        Command::ReownLinked {
            operator: op,
            manifest_out,
            apply,
            batch_size,
            lock_timeout,
            legacy_owner,
        } => {
            let ids = reown_linked::candidates(&mut conn, op, legacy_owner).await?;
            if legacy_owner == reown_linked::LegacyOwner::Platform {
                let left = reown_linked::retired_left_behind(&mut conn, op).await?;
                println!(
                    "REPORT\t{left} claim(s) owned by a RETIRED-linked author's own personal group \
                     are left in place (--legacy-owner platform)"
                );
            }
            println!(
                "reown-linked: operator={op} candidates={} (claims owned by a linked author's own \
                 personal group)",
                ids.len()
            );
            if ids.is_empty() {
                println!("RESULT\n  claims moved: 0 (nothing to move)");
                return Ok(0);
            }
            let opts = reown::Options {
                operator: op,
                mode: reown::DerivedMode::FollowClaim,
                manifest_out,
                apply,
                batch_size,
                lock_timeout,
                hide: hide::HideArgs::default(),
            };
            reown::validate(&opts)?;
            let report = reown::run(&mut conn, &opts, &ids, &mut stdout).await?;
            Ok(reown::exit_code(&report, &opts))
        }
        Command::LinkRetired {
            agents_file,
            operator: op,
            attest_shared_signer,
            apply,
        } => {
            let agents = operator::read_ids_file(&agents_file)?;
            if agents.is_empty() {
                anyhow::bail!("no agent ids in {}", agents_file.display());
            }
            // An attestation covers ONE former signer: the principals it names
            // are the ones THAT signer carried. Applied to several ids, one set
            // would be recorded as attested for every signer in the file.
            if attest_shared_signer.is_some() && agents.len() > 1 {
                anyhow::bail!(
                    "--attest-shared-signer attests the principals of ONE former shared signer, \
                     but {} lists {} agent ids; run it once per signer with a one-id file",
                    agents_file.display(),
                    agents.len()
                );
            }
            println!(
                "link-retired: operator={op} agents={} mode={}{}",
                agents.len(),
                if apply { "APPLY" } else { "DRY-RUN" },
                match &attest_shared_signer {
                    Some(p) => format!(" shared-signer attested={p:?}"),
                    None => String::new(),
                }
            );
            let results = link::run(
                &mut conn,
                &agents,
                op,
                attest_shared_signer.as_deref(),
                apply,
            )
            .await?;
            let mut refused = 0;
            for (a, s) in &results {
                if s.is_refusal() {
                    refused += 1;
                }
                println!("{}", link::describe(*a, s));
            }
            if !apply {
                println!("DRY RUN: every call above ran and was rolled back.");
            }
            Ok(if refused > 0 { 3 } else { 0 })
        }
        Command::ReownClaims {
            claims_file,
            operator: op,
            derived,
            manifest_out,
            apply,
            batch_size,
            lock_timeout,
            hide,
        } => {
            let ids = operator::read_ids_file(&claims_file)?;
            if ids.is_empty() {
                anyhow::bail!("no claim ids in {}", claims_file.display());
            }
            let opts = reown::Options {
                operator: op,
                mode: derived,
                manifest_out,
                apply,
                batch_size,
                lock_timeout,
                hide,
            };
            reown::validate(&opts)?;
            let report = reown::run(&mut conn, &opts, &ids, &mut stdout).await?;
            Ok(reown::exit_code(&report, &opts))
        }
        Command::ReownSeed { .. } => match seed_opts.expect("built above") {
            (Some(opts), _) => {
                let report = reown_seed::run_claims(&mut conn, &opts, &mut stdout).await?;
                Ok(reown_seed::claims_exit_code(&report, &opts))
            }
            (None, Some(opts)) => {
                let report = reown_seed::run_workflows(&mut conn, &opts, &mut stdout).await?;
                Ok(reown_seed::workflows_exit_code(&report, &opts))
            }
            (None, None) => unreachable!("built above"),
        },
        Command::FactorAudit {
            classes,
            unframed_only,
            operator: op,
            manifest_out,
            apply,
            reviewed,
            ruling,
            reason,
            sample,
            lock_timeout,
            statement_timeout,
        } => {
            let opts = factor_audit::Options {
                classes: factor_audit::parse_classes(&classes)?,
                unframed_only,
                manifest_out,
                apply,
                reviewed,
                operator: op,
                ruling,
                reason,
                sample,
                lock_timeout,
                statement_timeout,
            };
            factor_audit::validate(&opts)?;
            factor_audit::run(&mut conn, &opts, &mut stdout).await?;
            Ok(0)
        }
        Command::FactorAuditReverse {
            manifest,
            operator: op,
            reason,
            apply,
            lock_timeout,
            statement_timeout,
        } => {
            let opts = factor_audit::ReverseOptions {
                manifest,
                apply,
                operator: op,
                reason,
                lock_timeout,
                statement_timeout,
            };
            factor_audit::reverse(&mut conn, &opts, &mut stdout).await?;
            Ok(0)
        }
        Command::ReownWorkflows { .. } => {
            let (opts, names) = reown_wf_opts.expect("built above");
            let report = reown_workflows::run(&mut conn, &opts, &names, &mut stdout).await?;
            Ok(reown_workflows::exit_code(&report, &opts))
        }
        Command::BackfillIngestMarkers { .. } => {
            let opts = backfill_opts.expect("built above");
            let report =
                backfill_markers::run(&mut conn, &opts, &db.session_user, &mut stdout).await?;
            Ok(if report.batch_failures.is_empty() {
                0
            } else {
                2
            })
        }
        Command::ReverseIngestMarkers {
            manifest,
            apply,
            lock_timeout,
        } => {
            let r =
                backfill_markers::reverse(&mut conn, &manifest, apply, &lock_timeout, &mut stdout)
                    .await?;
            Ok(r.exit_code())
        }
        Command::TypeRetirements { .. } => {
            let opts = type_retirements_opts.expect("built above");
            let report =
                type_retirements::run(&mut conn, &opts, &db.session_user, &mut stdout).await?;
            Ok(if report.batch_failure.is_none() { 0 } else { 2 })
        }
        Command::ReverseRetirementTypes {
            manifest,
            apply,
            lock_timeout,
        } => {
            let r =
                type_retirements::reverse(&mut conn, &manifest, apply, &lock_timeout, &mut stdout)
                    .await?;
            Ok(r.exit_code())
        }
        Command::BackfillEvidenceEdges { .. } => {
            let opts = evidence_edges_opts.expect("built above");
            let report =
                evidence_edges::run(&mut conn, &opts, &db.session_user, &mut stdout).await?;
            Ok(if report.batch_failure.is_none() { 0 } else { 2 })
        }
        Command::StripEvidencePassages { .. } => {
            let opts = evidence_strip_opts.expect("built above");
            let report =
                evidence_strip::run(db.pool(), &opts, &db.session_user, &mut stdout).await?;
            Ok(if report.batch_failure.is_none() { 0 } else { 2 })
        }
        Command::VerifyEvidenceStrip {
            manifest,
            accept_held,
            statement_timeout,
        } => {
            let accepted = match &accept_held {
                Some(path) => evidence_strip::parse_accepted(
                    &std::fs::read_to_string(path)
                        .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?,
                )?,
                None => evidence_strip::Accepted::new(),
            };
            let r = evidence_strip::verify(
                db.pool(),
                &manifest,
                &accepted,
                &statement_timeout,
                &mut stdout,
            )
            .await?;
            Ok(r.exit_code())
        }
        Command::ReverseEvidenceEdges {
            manifest,
            apply,
            lock_timeout,
        } => {
            let r = evidence_edges::reverse(
                &mut conn,
                &manifest,
                apply,
                &lock_timeout,
                &db.session_user,
                &mut stdout,
            )
            .await?;
            Ok(r.exit_code())
        }
        Command::ReownWorkflowEdges {
            operator: op,
            manifest_out,
            confirm_count,
            ruling,
            reason,
            apply,
        } => {
            let who = client_scope::Operator::of_this_process(db.session_user.clone());
            let opts = workflow_edges::Options {
                operator: op,
                apply,
                confirm_count,
                ruling,
                reason,
                manifest_out,
            };
            workflow_edges::run(&mut conn, &opts, &who, &mut stdout).await?;
            Ok(0)
        }
        Command::RetirementDrift { limit } => {
            let report = retirement_drift::check(&mut conn).await?;
            for row in report.rows.iter().take(limit) {
                println!("{row}");
            }
            for row in report.no_edge.iter().take(limit) {
                println!("{}", row.no_edge_line());
            }
            println!("{report}");
            Ok(if report.rows.is_empty() { 0 } else { 3 })
        }
        Command::ListSplitPlans { include_retired } => {
            let rows = split_plans::list(&mut conn, include_retired).await?;
            for row in &rows {
                println!("{row}");
            }
            println!(
                "SPLIT-PLANS {} (read-only; nothing was changed)",
                rows.len()
            );
            Ok(0)
        }
        Command::ReverseWorkflowEdges {
            manifest,
            operator: op,
            reason,
            apply,
        } => {
            let who = client_scope::Operator::of_this_process(db.session_user.clone());
            let r = workflow_edges::reverse(
                &mut conn,
                &manifest,
                op,
                apply,
                &reason,
                &who,
                &mut stdout,
            )
            .await?;
            Ok(if apply && r.held > 0 { 3 } else { 0 })
        }
        Command::AuthorOrcidReport {
            limit,
            statement_timeout,
        } => {
            author_orcid_report::run(&mut conn, limit, &statement_timeout, &mut stdout).await?;
            Ok(0)
        }
        Command::LegacyDedupResidue { .. } => {
            let opts = residue_opts.expect("built above");
            let mut session = db
                .session(epigraph_db::visibility::SystemReason::DedupSweep)
                .await?;
            // The census and the pair guard read claims and edges raw: on a
            // login that cannot bypass row security they would see a subset,
            // short the counts, and miss a retracted identity edge.
            session.assert_privileged().await.map_err(|e| {
                anyhow::anyhow!("the maintenance connection cannot bypass row security: {e}")
            })?;
            let report =
                legacy_dedup_residue::run(&mut session, &opts, &db.session_user, &mut stdout)
                    .await?;
            Ok(
                if report.batch_failure.is_none() && report.failures.is_empty() {
                    0
                } else {
                    2
                },
            )
        }
        Command::ReverseLegacyDedupResidue {
            manifest,
            apply,
            lock_timeout,
        } => {
            let r = legacy_dedup_residue::reverse(
                &mut conn,
                &manifest,
                apply,
                &lock_timeout,
                &db.session_user,
                &mut stdout,
            )
            .await?;
            Ok(if r.held == 0 { 0 } else { 3 })
        }
        Command::ReconcileHashAgentDuplicates { .. } => {
            let opts = hash_agent_opts.expect("built above");
            let mut session = db
                .session(epigraph_db::visibility::SystemReason::DedupSweep)
                .await?;
            // The census and the pair guard read claims and edges raw: on a
            // login that cannot bypass row security they would see a subset,
            // short the counts, and miss a retracted identity edge.
            session.assert_privileged().await.map_err(|e| {
                anyhow::anyhow!("the maintenance connection cannot bypass row security: {e}")
            })?;
            let report =
                hash_agent_duplicates::run(&mut session, &opts, &db.session_user, &mut stdout)
                    .await?;
            Ok(if report.failures.is_empty() { 0 } else { 2 })
        }
        Command::RestrictClaims { claims_file, .. } => {
            let opts = restrict_opts.expect("built above");
            let ids = operator::read_ids_file(&claims_file)?;
            if ids.is_empty() {
                anyhow::bail!("no claim ids in {}", claims_file.display());
            }
            // It refolds belief through the session's viewer.
            let mut session = db
                .session(epigraph_db::visibility::SystemReason::TenancyBackfill)
                .await?;
            let (conn, viewer) = session.split();
            let report = restrict::run(conn, viewer, &opts, &ids, &mut stdout).await?;
            Ok(restrict::exit_code(&report, &opts))
        }
        Command::RegroupClaims { claims_file, .. } => {
            let opts = regroup_opts.expect("built above");
            let ids = operator::read_ids_file(&claims_file)?;
            if ids.is_empty() {
                anyhow::bail!("no claim ids in {}", claims_file.display());
            }
            // It refolds belief through the session's viewer.
            let mut session = db
                .session(epigraph_db::visibility::SystemReason::TenancyBackfill)
                .await?;
            let (conn, viewer) = session.split();
            let report = regroup::run(conn, viewer, &opts, &ids, &mut stdout).await?;
            Ok(regroup::exit_code(&report, &opts))
        }
        Command::HideEvidence {
            claims_file,
            operator: op,
            hide,
            apply,
            manifest_out,
            reason,
            lock_timeout,
        } => {
            let ids = operator::read_ids_file(&claims_file)?;
            if ids.is_empty() {
                anyhow::bail!("no claim ids in {}", claims_file.display());
            }
            let opts = hide::Standalone {
                operator: op,
                args: hide,
                apply,
                manifest_out,
                reason,
                lock_timeout,
            };
            hide::run_standalone(&mut conn, &opts, &ids, &mut stdout).await?;
            Ok(0)
        }
        Command::WithdrawClaims { .. } | Command::WithdrawClaimsReverse { .. } => {
            unreachable!("dispatched by run_withdraw before the shared connection is taken")
        }
        Command::DeleteFrames {
            ids_file,
            companion_claims_file,
            apply,
            confirm_delete,
            reason,
            lock_timeout,
            actor,
        } => {
            let frames = operator::read_ids_file(&ids_file)?;
            if frames.is_empty() {
                anyhow::bail!("no frame ids in {}", ids_file.display());
            }
            let companions = match &companion_claims_file {
                Some(p) => operator::read_ids_file(p)?.into_iter().collect(),
                None => std::collections::BTreeSet::new(),
            };
            let opts = delete_frames::Options {
                frames,
                companions,
                apply,
                confirm_delete,
                reason,
                lock_timeout,
                actor,
            };
            let report = delete_frames::run(&mut conn, &opts, &mut stdout).await?;
            Ok(if report.refused.is_empty() { 0 } else { 3 })
        }
        Command::SweepDcrClients {
            older_than_hours,
            reason,
            apply,
        } => {
            let who = client_scope::Operator::of_this_process(db.session_user.clone());
            let outcome =
                dcr_sweep::run(&mut conn, older_than_hours, apply, reason.as_deref(), &who).await?;
            for line in dcr_sweep::describe(&outcome) {
                println!("{line}");
            }
            Ok(0)
        }
        Command::ReprovisionWriteScopes {
            reverse: true,
            manifest,
            reason,
            apply,
            ..
        } => {
            let manifest = manifest.expect("clap: --reverse requires --manifest");
            let who = client_scope::Operator::of_this_process(db.session_user.clone());
            let outcome = write_scopes::reverse(&mut conn, &manifest, &reason, apply, &who).await?;
            for line in write_scopes::describe_reverse(&outcome) {
                println!("{line}");
            }
            Ok(if outcome.incomplete() { 3 } else { 0 })
        }
        Command::ReprovisionWriteScopes { .. } => {
            let opts = write_scopes_opts.expect("built above");
            let who = client_scope::Operator::of_this_process(db.session_user.clone());
            let outcome = write_scopes::run(&mut conn, &opts, &who).await?;
            for line in write_scopes::describe(&outcome) {
                println!("{line}");
            }
            Ok(0)
        }
        Command::ReownOauthClients {
            reverse: true,
            manifest,
            reason,
            apply,
            ..
        } => {
            let manifest = manifest.expect("clap: --reverse requires --manifest");
            let who = client_scope::Operator::of_this_process(db.session_user.clone());
            let o =
                reown_oauth_clients::reverse(&mut conn, &manifest, &reason, apply, &who).await?;
            for line in reown_oauth_clients::describe_reverse(&o) {
                println!("{line}");
            }
            Ok(o.exit_code())
        }
        Command::ReownOauthClients { .. } => {
            let opts = reown_clients_opts.expect("built above");
            let who = client_scope::Operator::of_this_process(db.session_user.clone());
            let o = reown_oauth_clients::run(&mut conn, &opts, &who).await?;
            for line in reown_oauth_clients::describe(&o) {
                println!("{line}");
            }
            Ok(o.exit_code())
        }
        Command::RetypeAgents {
            reverse: true,
            manifest,
            reason,
            apply,
            ..
        } => {
            let manifest = manifest.expect("clap: --reverse requires --manifest");
            let who = client_scope::Operator::of_this_process(db.session_user.clone());
            let o = retype_agents::reverse(&mut conn, &manifest, &reason, apply, &who).await?;
            for line in retype_agents::describe_reverse(&o) {
                println!("{line}");
            }
            Ok(o.exit_code())
        }
        Command::RetypeAgents { .. } => {
            let opts = retype_agents_opts.expect("built above");
            let who = client_scope::Operator::of_this_process(db.session_user.clone());
            let o = retype_agents::run(&mut conn, &opts, &who).await?;
            for line in retype_agents::describe(&o) {
                println!("{line}");
            }
            Ok(o.exit_code())
        }
        Command::BackfillSnapshotGroups { .. } => {
            let opts = snapshot_groups_opts.expect("built above");
            let who = client_scope::Operator::of_this_process(db.session_user.clone());
            let o = backfill_snapshot_groups::run(&mut conn, &opts, &who).await?;
            for line in backfill_snapshot_groups::describe(&o) {
                println!("{line}");
            }
            Ok(o.exit_code())
        }
        Command::ListDcrClients { older_than_hours } => {
            let rows = dcr_sweep::census(&mut conn, older_than_hours).await?;
            if rows.is_empty() {
                println!("no DCR clients");
            }
            for row in &rows {
                println!("{}", dcr_sweep::describe_census(row));
            }
            Ok(0)
        }
        cmd @ (Command::ArmAdminScopes(_) | Command::DisarmAdminScopes(_)) => {
            let (arm, a) = match cmd {
                Command::ArmAdminScopes(a) => (true, a),
                Command::DisarmAdminScopes(a) => (false, a),
                _ => unreachable!("matched above"),
            };
            let outcome = admin_scopes::run(&mut conn, arm, &a.reason, a.apply).await?;
            for line in admin_scopes::describe(&outcome) {
                println!("{line}");
            }
            Ok(0)
        }
        Command::GrantClientScope(a) | Command::RevokeClientScope(a) if !a.dry_run && !a.apply => {
            // Unreachable through clap (the `mode` group is required); kept so
            // a refactor that drops the group cannot turn a bare invocation
            // into a write.
            anyhow::bail!("exactly one of --dry-run or --apply is required")
        }
        cmd @ (Command::GrantClientScope(_) | Command::RevokeClientScope(_)) => {
            let (op, a) = match cmd {
                Command::GrantClientScope(a) => (client_scope::ScopeOp::Grant, a),
                Command::RevokeClientScope(a) => (client_scope::ScopeOp::Revoke, a),
                _ => unreachable!("matched above"),
            };
            let who = client_scope::Operator::of_this_process(db.session_user.clone());
            let outcome = client_scope::run(
                &mut conn,
                op,
                a.client,
                &a.scope,
                a.apply,
                a.reason.as_deref(),
                &who,
            )
            .await?;
            println!("{}", client_scope::describe(&outcome));
            Ok(0)
        }
        cmd @ (Command::GrantAuthorityScope(_) | Command::RevokeAuthorityScope(_)) => {
            let (op, a) = match cmd {
                Command::GrantAuthorityScope(a) => (client_scope::ScopeOp::Grant, a),
                Command::RevokeAuthorityScope(a) => (client_scope::ScopeOp::Revoke, a),
                _ => unreachable!("matched above"),
            };
            let who = client_scope::Operator::of_this_process(db.session_user.clone());
            let outcome =
                authority_scope::run(&mut conn, op, a.client, &a.scope, &a.reason, a.apply, &who)
                    .await?;
            for line in authority_scope::describe(&outcome) {
                println!("{line}");
            }
            Ok(0)
        }
        Command::SetWorkflowSubmitter {
            ids_file,
            canonical_names_file,
            without_submitter,
            reverse: reverse_manifest,
            submitter,
            operator: op,
            force_reassign,
            manifest_out,
            confirm_count,
            ruling,
            reason,
            apply,
        } => {
            let who = client_scope::Operator::of_this_process(db.session_user.clone());
            if let Some(path) = reverse_manifest {
                let r = workflow_submitter::reverse(
                    &mut conn,
                    &path,
                    op,
                    apply,
                    &reason,
                    &who,
                    &mut stdout,
                )
                .await?;
                return Ok(if apply && r.held > 0 { 3 } else { 0 });
            }
            let selection = if let Some(f) = ids_file {
                workflow_submitter::Selection::Ids(workflow_submitter::read_ids_file(&f)?)
            } else if let Some(f) = canonical_names_file {
                workflow_submitter::Selection::CanonicalNames(reown_workflows::read_names_file(&f)?)
            } else {
                debug_assert!(without_submitter);
                workflow_submitter::Selection::WithoutSubmitter
            };
            let opts = workflow_submitter::Options {
                selection,
                submitter: submitter.expect("clap requires --submitter"),
                operator: op,
                force_reassign,
                apply,
                confirm_count,
                ruling,
                reason,
                manifest_out,
            };
            let report = workflow_submitter::run(&mut conn, &opts, &who, &mut stdout).await?;
            Ok(workflow_submitter::exit_code(&report, &opts))
        }
        Command::ReownReverse {
            manifest,
            apply,
            batch_size,
            lock_timeout,
            allow_truncated_tail,
        } => {
            let opts = reverse::Options {
                manifests: manifest,
                apply,
                batch_size,
                lock_timeout,
                allow_truncated_tail,
            };
            // Its writes of declared edges go through the session's viewer.
            let mut session = db
                .session(epigraph_db::visibility::SystemReason::TenancyBackfill)
                .await?;
            let (conn, viewer) = session.split();
            let report = reverse::run(conn, viewer, &opts, &mut stdout).await?;
            Ok(if !report.batch_failures.is_empty() {
                2
            } else if !report.held.is_empty() {
                3
            } else {
                0
            })
        }
        Command::RetractReciprocalEdges { .. } => {
            let opts = reciprocal_opts.expect("built above");
            let report =
                reciprocal_edges::run(&mut conn, &opts, &db.session_user, &mut stdout).await?;
            Ok(if report.batch_failure.is_none() { 0 } else { 2 })
        }
        Command::ReverseReciprocalEdges {
            manifest,
            apply,
            lock_timeout,
        } => {
            let r = reciprocal_edges::reverse(
                &mut conn,
                &manifest,
                apply,
                &lock_timeout,
                &db.session_user,
                &mut stdout,
            )
            .await?;
            Ok(r.exit_code())
        }
        Command::RetireRepeatedEdges { .. } => {
            let opts = repeated_opts.expect("built above");
            let r = repeated_edges::run(&mut conn, &opts, &db.session_user, &mut stdout).await?;
            Ok(r.exit_code())
        }
        Command::ReverseRepeatedEdges {
            manifest,
            apply,
            lock_timeout,
        } => {
            let r = repeated_edges::reverse(
                &mut conn,
                &manifest,
                apply,
                &lock_timeout,
                &db.session_user,
                &mut stdout,
            )
            .await?;
            Ok(r.exit_code())
        }
        Command::WireDocumentFactors { .. } => {
            let opts = document_factor_opts.expect("built above");
            let mut session = db
                .session(epigraph_db::visibility::SystemReason::BeliefRecomputation)
                .await?;
            session.assert_privileged().await?;
            let (conn, viewer) = session.split();
            if opts.apply {
                let applied = document_factors_apply::apply(
                    conn,
                    viewer,
                    &opts,
                    &db.session_user,
                    &mut stdout,
                )
                .await?;
                Ok(applied.exit_code())
            } else {
                document_factors::dry_run(conn, viewer, &opts, &db.session_user, &mut stdout)
                    .await?;
                Ok(0)
            }
        }
        Command::ReverseDocumentFactors {
            manifest,
            apply,
            reason,
            lock_timeout,
            ..
        } => {
            let mut session = db
                .session(epigraph_db::visibility::SystemReason::BeliefRecomputation)
                .await?;
            session.assert_privileged().await?;
            let (conn, viewer) = session.split();
            let reversed = document_factors_apply::reverse(
                conn,
                viewer,
                &manifest,
                apply,
                &reason,
                &lock_timeout,
                &mut stdout,
            )
            .await?;
            Ok(reversed.exit_code())
        }
        Command::SplitPaper { .. } => {
            let opts = split_opts.expect("built above");
            split_paper::run(&mut conn, &opts, &db.session_user, &mut stdout).await?;
            Ok(0)
        }
        Command::ReverseSplitPaper {
            manifest,
            apply,
            lock_timeout,
        } => {
            split_paper::reverse(
                &mut conn,
                &manifest,
                apply,
                &lock_timeout,
                &db.session_user,
                &mut stdout,
            )
            .await?;
            Ok(0)
        }
        Command::HallucinationScreen { check } => {
            let today = chrono::Utc::now().date_naive();
            match check {
                HallucinationCheck::Orphans { viewer, run_date } => {
                    let date = run_date.unwrap_or(today);
                    hallucination_screen::print_orphans(db.pool(), viewer, date, &mut stdout)
                        .await?;
                }
                HallucinationCheck::Snowballs { viewer, run_date } => {
                    let date = run_date.unwrap_or(today);
                    hallucination_screen::print_snowballs(db.pool(), viewer, date, &mut stdout)
                        .await?;
                }
                HallucinationCheck::Contradictions { viewer, run_date } => {
                    let date = run_date.unwrap_or(today);
                    hallucination_screen::print_contradictions(
                        db.pool(),
                        viewer,
                        date,
                        &mut stdout,
                    )
                    .await?;
                }
            }
            Ok(0)
        }
        Command::MergePapers { .. } => {
            let opts = merge_opts.expect("built above");
            let report = merge_papers::run(&mut conn, &opts, &db.session_user, &mut stdout).await?;
            Ok(i32::from(report.refused))
        }
        Command::ReverseMergePapers {
            manifest,
            apply,
            lock_timeout,
        } => {
            let r = merge_papers::reverse(
                &mut conn,
                &manifest,
                apply,
                &lock_timeout,
                &db.session_user,
                &mut stdout,
            )
            .await?;
            Ok(r.exit_code())
        }
        Command::MergeAuthors { .. } => {
            let opts = merge_authors_opts.expect("built above");
            merge_authors::run(&mut conn, &opts, &mut stdout).await?;
            Ok(0)
        }
        Command::ScopeAuthors { .. } => {
            let opts = scope_authors_opts.expect("built above");
            let r = scope_authors::run(&mut conn, &opts, &db.session_user, &mut stdout).await?;
            Ok(r.exit_code())
        }
        Command::ReverseScopeAuthors {
            manifest,
            apply,
            lock_timeout,
        } => {
            let r = scope_authors::reverse(
                &mut conn,
                &manifest,
                apply,
                &lock_timeout,
                &db.session_user,
                &mut stdout,
            )
            .await?;
            Ok(r.exit_code())
        }
        Command::PaperCorrect { .. } => {
            let opts = paper_correct_opts.expect("built above");
            paper_correct::run(&mut conn, &opts, &mut stdout).await?;
            Ok(0)
        }
        Command::ClearBeliefCache { .. } => {
            let opts = clear_belief_cache_opts.expect("built above");
            let report = clear_belief_cache::run(&mut conn, &opts, &mut stdout).await?;
            Ok(report.exit_code())
        }
        Command::FrameBeliefProfile { .. } => {
            let opts = frame_belief_profile_opts.expect("built above");
            frame_belief_profile::run(&mut conn, &opts, &mut stdout).await?;
            Ok(0)
        }
        Command::AgentScopes { act } => {
            let who = client_scope::Operator::of_this_process(db.session_user.clone());
            act.run(&mut conn, &who).await
        }
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    match main_inner().await {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("epigraph-operator: {e:#}");
            std::process::exit(1);
        }
    }
}

//! Repository for the `group_memberships` table

use crate::errors::DbError;
use crate::repos::group_key_epoch::GroupKeyEpochRepository;
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use tracing::instrument;
use uuid::Uuid;

/// A row from the `group_memberships` table
#[derive(Debug, Clone, FromRow)]
pub struct MembershipRow {
    pub id: Uuid,
    pub group_id: Uuid,
    pub agent_id: Uuid,
    pub wrapped_key_share: Vec<u8>,
    pub epoch: i32,
    pub role: String,
    pub joined_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Outcome of [`GroupMembershipRepository::add_member_conn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddMemberOutcome {
    /// The membership was inserted at the epoch the caller named.
    Added {
        /// The new row's id.
        membership_id: Uuid,
    },
    /// The group has no current key epoch to hold a share for (409).
    NoCurrentEpoch,
    /// The share was wrapped for an epoch that is not the group's current one;
    /// nothing was written (409).
    EpochMismatch {
        /// The epoch the caller wrapped the share for.
        expected: i32,
        /// The group's current epoch.
        current: i32,
    },
}

/// Outcome of [`GroupMembershipRepository::revoke_member_unless_last_admin`].
///
/// Three-valued because the route maps each case to a different HTTP status,
/// and the caller cannot recover the distinction from a row count alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeOutcome {
    /// The membership was revoked.
    Revoked,
    /// The agent held no live membership in this group (404).
    NotAMember,
    /// The agent holds an admin row and no OTHER live admin exists; revoking
    /// would leave the group permanently unadministrable (409). An unrevoked
    /// admin row that has lapsed is not a live admin.
    LastAdmin,
}

/// Which kind of write a claim-control gate is asked about
/// ([`GroupMembershipRepository::owner_group_control_conn`]).
///
/// The two differ by exactly one source of authority: migration 392's
/// operated-agent grant, which the database admits for a claim's LABELS and
/// belief and refuses (`OPW01`) for every other column. A gate must not admit
/// what the database refuses, nor refuse what it admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlVerb {
    /// The claim's content: its properties, trace, or an act that retires it
    /// (supersede, dedup, retract). Direct and role-derived memberships only.
    Content,
    /// The claim's labels (`update_labels`, a label merge, the `resolved`
    /// label). Also admitted through migration 392's operator-team grant.
    Label,
}

/// The control a principal holds over a claim's owner group: "teams own"
/// (ownership P1). Ordered: an [`Control::Admin`] also holds
/// [`Control::Writer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Control {
    /// A live writer of the owner group: may patch, relabel, supersede, dedup.
    Writer,
    /// A live admin of the owner group: may also retire (withdraw) its claims.
    Admin,
}

impl Control {
    /// Whether `held` satisfies a gate that requires `self`.
    #[must_use]
    pub fn admits(self, held: Option<Self>) -> bool {
        held.is_some_and(|h| h >= self)
    }

    /// A stable label for logs and refusal texts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Writer => "writer",
            Self::Admin => "admin",
        }
    }
}

/// The team-scoped authority answer of
/// [`GroupMembershipRepository::team_authority_conn`]: one agent's live
/// standing in one group, as migration 431's `epigraph_team_authority`
/// answers it to an admitted caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TeamAuthority {
    /// The agent holds a live `writer` or `admin` role in the group.
    pub writer: bool,
    /// The agent holds a live `admin` role in the group.
    pub admin: bool,
    /// The agent's live human operator, for a member only (`None` for a
    /// registered human, an unlinked agent and every non-member).
    pub live_operator: Option<Uuid>,
}

/// Outcome of [`GroupMembershipRepository::team_authority_conn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeamAuthorityOutcome {
    /// The caller is admitted; the answer for the asked pair.
    Answered(TeamAuthority),
    /// The caller is neither a registered team-authority reader nor a live
    /// admin of the group. The refusal is audited by the database.
    Refused,
}

/// Repository for GroupMembership operations
pub struct GroupMembershipRepository;

impl GroupMembershipRepository {
    /// Insert a membership row as given, with no check of `epoch`.
    ///
    /// No route or tool calls this: it seeds rosters. A path that stores a
    /// share a caller wrapped uses [`Self::add_member_conn`], which compares
    /// the epoch the share was wrapped for with the group's current one.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool, wrapped_key_share))]
    pub async fn add_member(
        pool: &PgPool,
        group_id: Uuid,
        agent_id: Uuid,
        wrapped_key_share: &[u8],
        epoch: i32,
        role: &str,
    ) -> Result<Uuid, DbError> {
        let mut conn = pool.acquire().await?;
        Self::insert_member(
            &mut conn,
            group_id,
            agent_id,
            wrapped_key_share,
            epoch,
            role,
        )
        .await
    }

    /// Add an agent to a group with a key share wrapped for `expected_epoch`.
    ///
    /// `POST /api/v1/groups/:id/members` calls this on the caller's
    /// `ScopedPool::begin_as` transaction (backlog 323773fe), the same one its
    /// admin check ran on. On the application role
    /// `group_memberships_tenancy`'s `WITH CHECK` admits the row only through
    /// `epigraph_is_group_admin(group_id)`, which reads the CONNECTION's
    /// stamped principal; an unstamped connection is refused.
    ///
    /// # The epoch the share was wrapped for
    ///
    /// A wrapped share is bound to its epoch (the wrap AAD) and the server
    /// holds no key to check that with, so the caller states the epoch. It is
    /// compared with the current one under the locks a rotation takes
    /// (`GroupKeyEpochRepository::lock_current_epoch`), which are held until
    /// the caller's transaction ends: a rotation cannot land between the
    /// comparison and the row. A mismatch writes nothing.
    ///
    /// The locks last only as long as a transaction, so `conn` must be in one.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(conn, wrapped_key_share))]
    pub async fn add_member_conn(
        conn: &mut sqlx::PgConnection,
        group_id: Uuid,
        agent_id: Uuid,
        wrapped_key_share: &[u8],
        expected_epoch: i32,
        role: &str,
    ) -> Result<AddMemberOutcome, DbError> {
        let Some((_, current_epoch, _)) =
            GroupKeyEpochRepository::lock_current_epoch(conn, group_id).await?
        else {
            return Ok(AddMemberOutcome::NoCurrentEpoch);
        };
        if expected_epoch != current_epoch {
            return Ok(AddMemberOutcome::EpochMismatch {
                expected: expected_epoch,
                current: current_epoch,
            });
        }
        let membership_id = Self::insert_member(
            conn,
            group_id,
            agent_id,
            wrapped_key_share,
            current_epoch,
            role,
        )
        .await?;
        Ok(AddMemberOutcome::Added { membership_id })
    }

    async fn insert_member(
        conn: &mut sqlx::PgConnection,
        group_id: Uuid,
        agent_id: Uuid,
        wrapped_key_share: &[u8],
        epoch: i32,
        role: &str,
    ) -> Result<Uuid, DbError> {
        let row: (Uuid,) = sqlx::query_as(
            r#"
            INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role)
            VALUES ($1, $2, $3, $4, $5)
            RETURNING id
            "#,
        )
        .bind(group_id)
        .bind(agent_id)
        .bind(wrapped_key_share)
        .bind(epoch)
        .bind(role)
        .fetch_one(&mut *conn)
        .await?;

        Ok(row.0)
    }

    /// Revoke a member's access by setting `revoked_at`.
    ///
    /// Returns the number of rows revoked — **0 means the agent was not a live
    /// member**, which the route turns into a 404. This previously discarded
    /// `rows_affected()` and returned `Ok(())` unconditionally, so removing a
    /// non-member was a silent HTTP 204 and told the caller nothing.
    ///
    /// **This function has no callers and is not the removal path.** PR-20's
    /// `group_key_epochs.status = 'rotating'` and `groups.reseal_required_at`
    /// writes live in [`Self::revoke_member_unless_last_admin`], which is what
    /// `DELETE /api/v1/groups/:id/members/:agent_id` actually calls. FINAL-PLAN
    /// PR-20's *Files* line names `remove_member`; measured on this tree, that
    /// name resolves here, to a function nothing invokes, so following it
    /// literally would have marked nothing on any real removal. The correction
    /// is recorded in `docs/tenancy/progress.json`.
    ///
    /// # Serialised against acts on an operator link (backlog f1438bfb)
    ///
    /// A writer revoke ends acting authority (`epigraph_operator_actor` joins
    /// the live writer row), so the revoke runs in its own transaction under
    /// migration 107's link advisory lock, taken EXCLUSIVELY first
    /// ([`Self::lock_operator_links`]): an act that read the link under the
    /// shared lock (`AgentRepository::operator_actor_for_act`) commits before
    /// the revoke, or reads the revoke.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn remove_member(
        pool: &PgPool,
        group_id: Uuid,
        agent_id: Uuid,
    ) -> Result<u64, DbError> {
        let mut tx = pool.begin().await?;
        Self::lock_operator_links(&mut tx).await?;
        let result = sqlx::query(
            r#"
            UPDATE group_memberships
            SET revoked_at = now()
            WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL
            "#,
        )
        .bind(group_id)
        .bind(agent_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        Ok(result.rows_affected())
    }

    /// Migration 107's operator-link advisory lock (`epigraph.operator_links`),
    /// EXCLUSIVE and transaction-scoped, for a membership revoke (backlog
    /// f1438bfb).
    ///
    /// Revoking a `writer`/`admin` row ends the acting link of an agent whose
    /// link names that group (`epigraph_operator_actor` requires the live
    /// writer row), exactly as a link retire does. Every link writer and 191's
    /// retire verb take this lock exclusively, and an act that grants on the
    /// link reads it under the SHARED lock on its own transaction
    /// (`AgentRepository::operator_actor_for_act`). Taking it here makes the
    /// revoke wait for an act that already read the link, and makes an act
    /// that asks later wait for the revoke and read it. Taken FIRST, before
    /// any row lock, the order 191's retire uses (lock, then membership rows,
    /// then the group row), so a revoke and a retire never wait on each other
    /// in opposite orders.
    ///
    /// `conn` must be a transaction: on an autocommit connection the lock is
    /// released when the statement ends.
    async fn lock_operator_links(conn: &mut sqlx::PgConnection) -> Result<(), DbError> {
        sqlx::query(
            "SELECT pg_catalog.pg_advisory_xact_lock(\
                 pg_catalog.hashtext('epigraph.operator_links'))",
        )
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// Revoke a member, refusing to revoke the group's LAST live admin.
    ///
    /// **The rows the decision reads are locked before the decision is made.**
    /// The route used to do this as
    /// `get_member_role` -> `count_live_admins_excluding` -> `remove_member`,
    /// three round-trips on the pool with no transaction. That is check-then-act
    /// across three snapshots: two concurrent removals of admins A and B, when A
    /// and B are the only two admins, EACH see one other admin, both pass, and
    /// both revoke — leaving zero admins, which is precisely the outcome the
    /// guard exists to prevent and for which there is no break-glass path
    /// (`require_group_admin` is the only way in). "Both would have to pass a
    /// check against a roster that includes the other" was the reasoning error:
    /// they both do pass, *because* each sees the other.
    ///
    /// Folding the count into the writing `UPDATE` is NECESSARY BUT NOT
    /// SUFFICIENT, and this doc comment used to claim otherwise — it said the
    /// two removals "serialise on the row locks the `UPDATE` takes". They do
    /// not. An `UPDATE` locks the row it WRITES, not the rows its `WHERE`
    /// clause READS. Removals of admins A and B write different rows, so they
    /// never block each other, and each one's `EXISTS` reads the other's row
    /// without locking it: both still see a second live admin, both proceed,
    /// and the group still ends with zero admins. One statement is one
    /// snapshot; it is just not a snapshot anyone else is excluded from.
    ///
    /// So the transaction OPENS by locking the group's ENTIRE live roster —
    /// `WHERE group_id = $1 AND revoked_at IS NULL ORDER BY agent_id
    /// FOR UPDATE`. Of the members there when it began, that set contains every
    /// row the guard subsequently touches: the rows its `EXISTS` can match (the
    /// subquery only narrows the roster further, with `agent_id <> $2` and
    /// `role = 'admin'`) AND the target row the `UPDATE` writes. (A member added
    /// since is not in it; see the lock-order section.) Any two concurrent removals in the same group
    /// therefore ask for the same rows before either decides, so the second
    /// cannot reach the guard until the first commits. When it unblocks, READ
    /// COMMITTED re-applies the lock statement's own qual to the newly
    /// committed row version: a just-revoked member drops out of the set rather
    /// than raising a serialization failure, and the guard `UPDATE` that
    /// follows takes a fresh statement snapshot that includes the winner's
    /// commit. The loser's `EXISTS` therefore finds no other live admin, and it
    /// refuses.
    ///
    /// The roster, not just the admin rows, is deliberate. Locking only the
    /// admins would be enough for the guard itself, but it would leave the
    /// target row of a non-admin removal outside the ordered lock set, to be
    /// picked up later by the `UPDATE`; see the lock-order section below for
    /// why every `group_memberships` row this transaction touches must be
    /// acquired by that one ordered statement.
    ///
    /// Locking ZERO rows means the group has no live member at all — so, a
    /// fortiori, no live admin. That is benign, and deliberately not an early
    /// return: the guard `UPDATE` then matches nothing, the follow-up read
    /// finds no live row either, and the caller gets `NotAMember`, which is the
    /// same answer it got before this lock existed.
    ///
    /// The follow-up read runs in the same transaction and only discriminates
    /// *why* zero rows changed.
    ///
    /// # LIVE is migration 273's roster, not `revoked_at IS NULL` alone
    ///
    /// An admin row can LAPSE without being revoked (migrations 164 and 235),
    /// and its holder administers nothing: `require_group_admin` refuses it. So
    /// the guard's `EXISTS` reads `epigraph_group_live_roster`, and a lapsed
    /// admin row beside the target does not permit the removal. Only the
    /// `EXISTS` does: the opening lock still takes every unrevoked row, lapsed
    /// ones included (the lock-order section says why it must). An admin row is
    /// kept, lapsed or not, while no other live admin exists; migration 235's
    /// team-group verb decides the same way (GRP02). That function answers only
    /// a session that reads the group's roster (one stamped with the group, a
    /// maintenance session or a superuser); any other would be told
    /// `LastAdmin`, but the re-key mark below refuses such a session first.
    ///
    /// Membership rows are locked, the registrations and allowances a lapse
    /// depends on are not: an admin that lapses after the guard has read the
    /// roster is counted as live.
    ///
    /// # PR-20: the removal MARKS the rotation obligation
    ///
    /// On the `Revoked` arm only, and in the same transaction, this now records
    /// FINAL-PLAN §6.7's obligation: `groups.reseal_required_at` is set and the
    /// group's current key epoch moves to `status = 'rotating'`. The removed
    /// member keeps a share that still decrypts everything sealed before the
    /// rotation, so revocation on its own discharges nothing, and an obligation
    /// nobody can see is one nobody services.
    ///
    /// The `groups` mark goes through migration 181's definer,
    /// `epigraph_mark_group_reseal_required` (ruling R-56, backlog 323773fe),
    /// not a direct `UPDATE groups`: on the application role `groups_tenancy`'s
    /// `WITH CHECK` admits only the group's CREATOR, so a direct write refused
    /// the whole removal for every other admin. The definer writes that one
    /// column for a live admin of the group (or a privileged session) and
    /// refuses anyone else with 42501 (`GRA01`), and an elevated session
    /// with 42501 (`GRA03`).
    ///
    /// It is called BEFORE the guarded revoke, inside a savepoint, because the
    /// definer decides on the CALLER's admin row: an admin removing itself
    /// would otherwise no longer be an admin by the time the mark is asked
    /// for. When nothing is revoked (`LastAdmin`, `NotAMember`) the
    /// transaction rolls back to the savepoint, so the mark is undone and the
    /// outcome is as if it had never been taken. The roster lock is taken
    /// before the savepoint and survives that rollback.
    ///
    /// It MARKS and does not enqueue. §6.7 is explicit that an automatic
    /// re-seal is deliberately not built: re-sealing needs the group key, which
    /// by §6.5.6 the server does not have, so a job scheduled here could only
    /// ever fail.
    ///
    /// Both marks are KEPT on the `Revoked` arm alone. The loser of the
    /// concurrent last-admin race sees `rows_affected() == 0` and returns
    /// `LastAdmin`; it revoked nobody, and its `groups` mark is rolled back to
    /// the savepoint, so it marks nothing.
    ///
    /// `COALESCE(reseal_required_at, now())` rather than the plan's bare
    /// `now()`, and this is a deliberate documented deviation: the obligation
    /// dates from the FIRST unrotated removal. A bare `now()` restarts the
    /// clock on every subsequent removal, so a group with steady membership
    /// churn would never age past the seven days §6.7's gauge measures — the
    /// groups most in need of the alert would be exactly the ones excluded from
    /// it. Rotation does not clear the field either (see
    /// `GroupKeyEpochRepository::rotate_conn`); §6.7 point 3 gives that to the
    /// re-seal handler, when the last `claim_encryption` row has actually
    /// moved.
    ///
    /// Lock order across the three tables is `group_memberships`, then
    /// `groups`, then `group_key_epochs`, and the `FOR UPDATE` above does NOT
    /// change it: it is on `group_memberships`, the table this transaction
    /// already took first. That is why it was preferred to locking the
    /// `groups` row instead — taking one here FIRST would invert the order
    /// against `CommunityRepository::remove_member`, which holds the
    /// `group_memberships` roster while it writes `groups` for the SAME id (the
    /// community projection is id-preserving). Since batch F that function's
    /// definer (`epigraph_community_remove_member`, migration 106) and its
    /// `add_member` twin DO take a `groups` row lock, but only AFTER the same
    /// roster lock, so the order is unchanged. Taking the `groups` mark before
    /// the guard `UPDATE` does not change it either: that `UPDATE` acquires no
    /// new `group_memberships` lock when its target is in the roster already
    /// held, so the acquisitions are still roster, then `groups`, then
    /// `group_key_epochs`. `GroupKeyEpochRepository::rotate_conn` takes the same
    /// two it needs in the same relative order — roster first, epoch row
    /// second — for exactly this reason: the reverse would let a rotation
    /// holding the epoch row wait on a removal holding the roster while the
    /// removal waited on the epoch row.
    ///
    /// WITHIN `group_memberships`, every row of a member who was there when that
    /// one opening statement began is acquired by it, and it selects the same rows in the same
    /// order as `rotate_conn`'s roster lock: same table, same predicate, same
    /// `ORDER BY` (the two literals differ only in line breaks). The
    /// guard `UPDATE`'s own row lock is then not an additional acquisition: the
    /// target is already in the roster, so the `UPDATE` re-takes a lock the
    /// transaction holds. That is what makes the ordering argument true rather
    /// than merely plausible — a rotation and a removal on one group request
    /// the identical row set in the identical `agent_id` order, so they queue.
    /// Narrowing the lock statement (to admins only, say) would break this,
    /// because a non-admin target would then be acquired AFTER rows that sort
    /// above it. Two concurrent removals of DIFFERENT members of one group both
    /// still succeed; they serialise on the shared roster, and neither is
    /// refused.
    ///
    /// The exception is a target ADDED while the opening statement waited: it is
    /// not in that statement's snapshot, so the `UPDATE` locks it last, after
    /// rows that may sort above it. A rotation or an addition that began later
    /// can hold that row and wait for the others, and PostgreSQL ends one of
    /// the two (`40P01`) with nothing written. A lock of its own
    /// per group would order these three functions, not the community and team
    /// definers that lock the same rows, so the error stays possible and the
    /// routes answer it as a refusal to retry ([`DbError::is_lock_conflict`]).
    ///
    /// [`Self::add_member_conn`] takes the same roster lock, so it queues with
    /// this function. `FOR UPDATE` does not prevent an `INSERT` by a path that
    /// takes no such lock (the team-group verbs), which can still add an admin
    /// the lock set never saw. That direction is safe here: it can only make
    /// the guard's `EXISTS` true, i.e. permit a removal that leaves the group
    /// with the admin just added.
    ///
    /// # The operator-link lock comes first (backlog f1438bfb)
    ///
    /// Before any of the row locks above, the transaction takes migration
    /// 107's link advisory lock EXCLUSIVELY (`lock_operator_links`): revoking a
    /// writer row ends the acting link of an agent whose link names this
    /// group, so the revoke must not land between an act's read of that link
    /// (`AgentRepository::operator_actor_for_act`, under the shared lock) and
    /// the act's commit. The full order is therefore: the link lock, the
    /// roster, `groups`, `group_key_epochs`; 191's retire takes the lock first
    /// as well.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if any statement fails.
    #[instrument(skip(pool))]
    pub async fn revoke_member_unless_last_admin(
        pool: &PgPool,
        group_id: Uuid,
        agent_id: Uuid,
    ) -> Result<RevokeOutcome, DbError> {
        let mut tx = pool.begin().await?;
        let outcome =
            Self::revoke_member_unless_last_admin_conn(&mut tx, group_id, agent_id).await?;
        tx.commit().await?;
        Ok(outcome)
    }

    /// [`Self::revoke_member_unless_last_admin`] on a transaction the CALLER
    /// owns: every statement above, in the same order, and no `BEGIN` /
    /// `COMMIT` of its own. The roster lock is held until the caller commits,
    /// so the guard's argument is unchanged as long as `conn` is a transaction.
    ///
    /// # An autocommit connection is refused, before anything else runs
    ///
    /// On a bare autocommit connection each statement is its own transaction,
    /// so the roster lock would be released as soon as the lock statement
    /// finished and two concurrent removals could again each see the other
    /// admin. The type cannot say "a transaction" (`ScopedTx` derefs to a
    /// plain `PgConnection`, and a caller may have opened its transaction
    /// with a raw `BEGIN` sqlx does not track), so the FIRST statement is a
    /// probe: `SAVEPOINT` outside a transaction block is SQLSTATE 25P01, and
    /// that is answered as [`DbError::InvalidData`] with nothing locked or
    /// written (backlog 556c5416). Before the probe the call was still
    /// refused, but only by accident: the re-key mark's own `SAVEPOINT`, after
    /// the roster lock had already been taken and dropped, raised a bare 25P01.
    ///
    /// `DELETE /api/v1/groups/:id/members/:agent_id` calls this on the
    /// caller's `ScopedPool::begin_as` transaction (backlog 323773fe), the
    /// same one its admin check ran on.
    ///
    /// # Errors
    /// Returns `DbError::InvalidData` on an autocommit connection (nothing
    /// locked or written), `DbError::QueryFailed` if any statement fails.
    #[instrument(skip(conn))]
    pub async fn revoke_member_unless_last_admin_conn(
        conn: &mut sqlx::PgConnection,
        group_id: Uuid,
        agent_id: Uuid,
    ) -> Result<RevokeOutcome, DbError> {
        let tx = conn;

        // A TRANSACTION, OR NOTHING (see the doc comment). The probe is a
        // savepoint of its own, released at once, so it leaves the caller's
        // transaction exactly as it found it.
        match sqlx::query("SAVEPOINT revoke_member_requires_tx")
            .execute(&mut *tx)
            .await
        {
            Ok(_) => {}
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("25P01") => {
                return Err(DbError::InvalidData {
                    reason: "revoke_member_unless_last_admin_conn: the connection is not inside \
                             a transaction block, so the roster lock would not be held; open a \
                             transaction and call it on that. Nothing was locked or revoked."
                        .to_string(),
                });
            }
            Err(e) => return Err(e.into()),
        }
        sqlx::query("RELEASE SAVEPOINT revoke_member_requires_tx")
            .execute(&mut *tx)
            .await?;

        // THE OPERATOR-LINK LOCK, EXCLUSIVE, BEFORE ANY ROW LOCK (backlog
        // f1438bfb). Revoking a writer row ends the acting link of an agent
        // whose link names this group, so the revoke is serialised against an
        // act that read that link under the shared lock
        // (`AgentRepository::operator_actor_for_act`): it waits for that act's
        // commit, and an act that asks later waits for this one and reads the
        // revoke. First, as 191's retire takes it, so the order across the
        // two is lock, roster, `groups` row. After the transaction probe, so an
        // autocommit connection is still refused with nothing locked.
        Self::lock_operator_links(&mut *tx).await?;

        // THE ROWS THE GUARD READS AND WRITES, LOCKED BEFORE IT READS THEM.
        // The `UPDATE` below locks only the row it writes; this locks the whole
        // live roster, which contains both that row and every row its `EXISTS`
        // consults, except a member added while this statement waits (see the
        // doc comment). The predicate and the `ORDER BY` are IDENTICAL to
        // `GroupKeyEpochRepository::rotate_conn`'s roster lock — same table,
        // same qual, same order — so the two functions request the same rows in
        // the same sequence. Keep them identical: this is the whole of the
        // ordering argument in the doc comment. See that comment for the READ
        // COMMITTED re-evaluation that makes the loser refuse, and for why zero
        // locked rows is benign.
        //
        // The binding exists only to feed the debug line below; the LOCK is the
        // point, not the rows. Do not delete the query along with the log.
        let locked_roster: Vec<(Uuid,)> = sqlx::query_as(
            r#"
            SELECT agent_id
            FROM group_memberships
            WHERE group_id = $1
              AND revoked_at IS NULL
            ORDER BY agent_id
            FOR UPDATE
            "#,
        )
        .bind(group_id)
        .fetch_all(&mut *tx)
        .await?;

        tracing::debug!(
            locked_roster = locked_roster.len(),
            "last-admin guard: locked the group's live roster"
        );

        // FINAL-PLAN §6.7 point 2, taken BEFORE the guard and kept only if the
        // guard revokes (see the doc comment). The savepoint is opened after
        // the roster lock, so rolling back to it keeps the lock. A raw
        // statement, not a nested sqlx transaction: the caller's transaction
        // may have been opened with a raw `BEGIN` that sqlx does not track, and
        // `SAVEPOINT` outside a transaction block is an error rather than a
        // silent autocommit.
        sqlx::query("SAVEPOINT revoke_member_reseal_mark")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT public.epigraph_mark_group_reseal_required($1)")
            .bind(group_id)
            .execute(&mut *tx)
            .await?;

        let result = sqlx::query(
            r#"
            UPDATE group_memberships
            SET revoked_at = now()
            WHERE group_id = $1
              AND agent_id = $2
              AND revoked_at IS NULL
              AND (
                    role <> 'admin'
                 OR EXISTS (
                        SELECT 1 FROM public.epigraph_group_live_roster($1) r
                        WHERE r.agent_id <> $2
                          AND r.role = 'admin'
                    )
              )
            "#,
        )
        .bind(group_id)
        .bind(agent_id)
        .execute(&mut *tx)
        .await?;

        let outcome = if result.rows_affected() > 0 {
            // The `groups` mark taken above stands. See this function's doc
            // comment for why the timestamp is COALESCEd (migration 181's body)
            // and why nothing is enqueued.
            //
            // The mark goes on the epoch row because `groups.status` cannot
            // hold it: `groups_status_check` admits only
            // active|suspended|deprovisioned, while
            // `group_key_epochs_status_check` admits active|rotating|retired.
            // The group stays usable — `GroupKeyEpochRepository::get_current_epoch`
            // treats `rotating` as current — so a removal records a debt
            // rather than causing an outage.
            sqlx::query(
                r#"
                UPDATE group_key_epochs
                SET status = 'rotating'
                WHERE group_id = $1 AND status = 'active'
                "#,
            )
            .bind(group_id)
            .execute(&mut *tx)
            .await?;

            sqlx::query("RELEASE SAVEPOINT revoke_member_reseal_mark")
                .execute(&mut *tx)
                .await?;
            RevokeOutcome::Revoked
        } else {
            // Nothing was revoked, so nothing may be marked: undo the
            // `groups` mark. The roster lock predates the savepoint and stays.
            sqlx::query("ROLLBACK TO SAVEPOINT revoke_member_reseal_mark")
                .execute(&mut *tx)
                .await?;
            // Zero rows: either no live membership at all, or the guard bit.
            let still_live: (bool,) = sqlx::query_as(
                r#"
                SELECT EXISTS (
                    SELECT 1 FROM group_memberships
                    WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL
                )
                "#,
            )
            .bind(group_id)
            .bind(agent_id)
            .fetch_one(&mut *tx)
            .await?;

            if still_live.0 {
                RevokeOutcome::LastAdmin
            } else {
                RevokeOutcome::NotAMember
            }
        };

        Ok(outcome)
    }

    /// Count the group's live admins OTHER than `exclude_agent_id`.
    ///
    /// The last-admin guard on `DELETE /api/v1/groups/:id/members/:agent_id`
    /// does NOT use this: a separate count is a second snapshot, and two
    /// concurrent removals both pass it. That guard is
    /// [`Self::revoke_member_unless_last_admin`], which folds the count into the
    /// writing `UPDATE`. It was retained for PR-18's privatization approver
    /// check, which needs "≥ 2 live admins other than the plan author" on the
    /// target group as a read-only precondition — but PR-18's third slice folded
    /// that check into `InstanceAdminRepository::privatization_authority`, a
    /// single probe that answers all of FINAL-PLAN §6.6's conditions in one
    /// statement. **This function now has NO production caller**: what remains
    /// is its own regression coverage in
    /// `crates/epigraph-api/tests/group_lifecycle.rs`, which is what pins the
    /// "other than" semantics that `privatization_authority` restates.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn count_live_admins_excluding(
        pool: &PgPool,
        group_id: Uuid,
        exclude_agent_id: Uuid,
    ) -> Result<i64, DbError> {
        let row: (i64,) = sqlx::query_as(
            r#"
            SELECT count(*) FROM group_memberships
            WHERE group_id = $1
              AND role = 'admin'
              AND revoked_at IS NULL
              AND agent_id <> $2
            "#,
        )
        .bind(group_id)
        .bind(exclude_agent_id)
        .fetch_one(pool)
        .await?;

        Ok(row.0)
    }

    /// The group's EXPLICIT members whose membership row still counts: see
    /// [`Self::get_members_conn`]. On an unstamped pool connection that is not
    /// a maintenance or superuser session this answers EMPTY (migration 273's
    /// gate): it is for operator tools and tests.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn get_members(pool: &PgPool, group_id: Uuid) -> Result<Vec<MembershipRow>, DbError> {
        let mut conn = pool.acquire().await?;
        Self::get_members_conn(&mut conn, group_id).await
    }

    /// [`Self::get_members`] over a borrowed connection, for
    /// `GET /api/v1/groups/:id` on the caller's stamped read (backlog
    /// 323773fe).
    ///
    /// The unrevoked `group_memberships` rows of the group that still COUNT
    /// (backlog f712db53): a row LAPSES without being revoked (migration 164:
    /// a row in a verb-made team group while its human is no longer a live
    /// human operator; migration 235: a personal-group row of an allowlisted
    /// agent once the allowance stops naming the owner), and a lapsed row is
    /// not a member. Liveness is migration 273's
    /// `epigraph_group_live_roster(group)`, which answers only when the
    /// connection's stamp holds the group (or on a maintenance or superuser
    /// session): on the caller's stamped read that is "the caller live-reads
    /// the group", the same authority row security already gives these rows.
    /// It does NOT ask `epigraph_live_memberships` per member: since
    /// migration 236 that answers only for the session principal.
    ///
    /// This is the EXPLICIT roster, and only that: a member DERIVED from a
    /// role binding (migration 165) holds no row and no key share, so it is
    /// not listed (273's header: no derived roster oracle).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(conn))]
    pub async fn get_members_conn(
        conn: &mut sqlx::PgConnection,
        group_id: Uuid,
    ) -> Result<Vec<MembershipRow>, DbError> {
        let rows: Vec<MembershipRow> = sqlx::query_as(
            r#"
            SELECT m.id, m.group_id, m.agent_id, m.wrapped_key_share, m.epoch, m.role,
                   m.joined_at, m.revoked_at
            FROM group_memberships m
            WHERE m.group_id = $1 AND m.revoked_at IS NULL
              AND m.agent_id IN (SELECT r.agent_id FROM public.epigraph_group_live_roster($1) r)
            ORDER BY m.joined_at ASC
            "#,
        )
        .bind(group_id)
        .fetch_all(&mut *conn)
        .await?;

        Ok(rows)
    }

    /// Whether `agent_id` is a LIVE member of a group: see
    /// [`Self::is_member_conn`]. On an unstamped pool connection that is not a
    /// maintenance or superuser session this answers `false` for everyone
    /// (migration 236's principal gate): a request path calls the connection
    /// form on its stamped connection instead.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn is_member(pool: &PgPool, group_id: Uuid, agent_id: Uuid) -> Result<bool, DbError> {
        let mut conn = pool.acquire().await?;
        Self::is_member_conn(&mut conn, group_id, agent_id).await
    }

    /// [`Self::is_member`] over a borrowed connection: the membership gate of
    /// `GET /api/v1/groups/:id` and of the group-scoped claim routes, on the
    /// caller's stamped connection (backlog 323773fe).
    ///
    /// Decided by `epigraph_live_memberships(agent)`, the definer
    /// `Viewer::resolve` builds every viewer's group set from (backlog
    /// f712db53), so the gate and the reads it guards agree on who is a
    /// member: a member DERIVED from a role binding (migration 165), which
    /// holds no row, IS a member; an unrevoked row that has LAPSED
    /// (migrations 164 and 235) is NOT. The raw roster read this replaces
    /// (`revoked_at IS NULL`) refused the first and admitted the second.
    ///
    /// `conn` must be stamped with `agent_id` as its principal (a connection
    /// stamped from `agent_id`'s own viewer, as every request caller's is):
    /// since migration 236 the definer answers only for the session
    /// principal, so asked about any other agent this answers `false`
    /// (fail-closed), as [`Self::agent_writes_group_conn`] does.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(conn))]
    pub async fn is_member_conn(
        conn: &mut sqlx::PgConnection,
        group_id: Uuid,
        agent_id: Uuid,
    ) -> Result<bool, DbError> {
        let row: (bool,) = sqlx::query_as(
            r#"
            SELECT EXISTS (
                SELECT 1 FROM public.epigraph_live_memberships($2)
                WHERE group_id = $1
            )
            "#,
        )
        .bind(group_id)
        .bind(agent_id)
        .fetch_one(&mut *conn)
        .await?;

        Ok(row.0)
    }

    /// The LIVE role of a member within a group: see
    /// [`Self::get_member_role_conn`]. On an unstamped pool connection that is
    /// not a maintenance or superuser session this answers `None` for everyone
    /// (migration 236's principal gate): a request path calls the connection
    /// form on its stamped connection instead.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn get_member_role(
        pool: &PgPool,
        group_id: Uuid,
        agent_id: Uuid,
    ) -> Result<Option<String>, DbError> {
        let mut conn = pool.acquire().await?;
        Self::get_member_role_conn(&mut conn, group_id, agent_id).await
    }

    /// [`Self::get_member_role`] over a borrowed connection.
    ///
    /// Exists for `POST /api/v1/groups/:id/rotate` (and, since backlog
    /// 323773fe, the member routes), whose whole body runs on
    /// one `ScopedPool::begin_as` transaction: the handler must decide
    /// authorization on the SAME stamped connection that performs the rotation,
    /// and it must reach the raw application pool nowhere, because
    /// `crates/epigraph-db/tests/no_unscoped_pool.rs` holds
    /// `crates/epigraph-api/src/routes/groups.rs` at an exact site count with
    /// no headroom above [`HIGH_WATER`](no_unscoped_pool).
    ///
    /// A sibling rather than a signature change on `get_member_role`: making
    /// that function generic over `sqlx::PgExecutor` would move it into
    /// `visibility_lint.rs`'s `EXECUTOR_WITHOUT_VIEWER` register and rewrite
    /// two call sites this PR has no reason to touch.
    ///
    /// # The role is the LIVE one (backlogs 93ed2ec3, f712db53)
    ///
    /// Read from `epigraph_live_memberships(agent)`, the definer
    /// `Viewer::resolve` reads, not from the raw roster row. So an unrevoked
    /// ADMIN row that has lapsed (migration 164: its human is no longer a live
    /// human operator; migration 235: an allowlisted agent's allowance no
    /// longer names the owner) answers `None`, and `require_group_admin_conn`
    /// refuses it on every REST group admin route, as claim reads already
    /// end at its next resolve. A member derived from a role binding
    /// (migration 165) answers its derived role (`reader` or `writer`, never
    /// `admin`). The definer may answer two rows for one group (a direct row
    /// and a derived one); the STRONGEST is the member's role: `admin`, then
    /// `writer`, then `reader`.
    ///
    /// As for [`Self::is_member_conn`], `conn` must be stamped with
    /// `agent_id` as its principal (migration 236); for any other agent the
    /// answer is `None` (fail-closed).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(conn))]
    pub async fn get_member_role_conn(
        conn: &mut sqlx::PgConnection,
        group_id: Uuid,
        agent_id: Uuid,
    ) -> Result<Option<String>, DbError> {
        let row: Option<(String,)> = sqlx::query_as(
            r#"
            SELECT role FROM public.epigraph_live_memberships($2)
            WHERE group_id = $1
            ORDER BY CASE role WHEN 'admin' THEN 0 WHEN 'writer' THEN 1 ELSE 2 END
            LIMIT 1
            "#,
        )
        .bind(group_id)
        .bind(agent_id)
        .fetch_optional(&mut *conn)
        .await?;

        Ok(row.map(|r| r.0))
    }

    /// Every live `(group_id, role)` pair for one agent.
    ///
    /// This is the single query behind `Viewer::resolve`
    /// (`crates/epigraph-db/src/visibility.rs`) and therefore sits on the hot
    /// path of every authenticated request once PR-07 attaches the extractor.
    /// It is served index-only by `idx_group_memberships_agent_live`
    /// (`migrations/060_group_tenancy_tables.sql:266-268`), whose columns are
    /// `(agent_id, group_id, role) WHERE revoked_at IS NULL` — exactly this
    /// predicate and exactly this projection, in that order.
    ///
    /// Rows are returned unordered. The partial unique index
    /// `group_memberships_one_live (group_id, agent_id) WHERE revoked_at IS
    /// NULL` (`migrations/060_group_tenancy_tables.sql:263-264`) guarantees at
    /// most one live row per `(group_id, agent_id)`, so a duplicate `group_id`
    /// is not reachable through the schema; `Viewer::resolve` still sorts and
    /// dedups defensively, because the bind it produces is fed to a `= ANY($V)`
    /// whose cost is proportional to the array length and nothing downstream
    /// should have to trust an index it cannot see.
    ///
    /// # Why this goes through `epigraph_live_memberships()` and not the table
    ///
    /// PR-17. This is the ONE statement in the system that provably runs with
    /// no tenancy GUC set, and it reads the table those GUCs are derived from.
    /// `Viewer::resolve` cannot use `ScopedPool::acquire_as` to stamp the
    /// connection first, because `acquire_as` takes the very `Viewer` this call
    /// is constructing — the dependency is circular by nature, not by oversight.
    ///
    /// Migration 077's `group_memberships_tenancy` keys its non-bypass arms on
    /// `epigraph_session_groups()` and `epigraph_principal_id()`, both of which
    /// are empty on an unstamped connection. Read directly, this query would
    /// therefore return ZERO rows for every principal once the app connects as a
    /// non-owner role; every viewer would resolve to `group_ids = []`; and the
    /// whole corpus would silently narrow to `visibility = 'public'` for its own
    /// owners. That is the sec-F1 defect, one layer ABOVE where the plan looks
    /// for it — it defeats RLS from above rather than from below, and it is
    /// fail-closed and invisible, indistinguishable from data loss.
    ///
    /// MEASURED on the throwaway at head 079, as `epigraph_app` with no GUCs:
    /// the direct read returns 0 rows and this call returns 1.
    ///
    /// `epigraph_live_memberships(uuid)` is `SECURITY DEFINER`, owned by
    /// `epigraph_maintenance`, `REVOKE`d from `PUBLIC` and granted only to
    /// `epigraph_app`. Inside its frame `current_user` is the owner, so
    /// `epigraph_definer_bypass()` is true and the policy's definer disjunct
    /// admits the scan. Since migration 236 it answers only for the session
    /// principal (see below).
    ///
    /// The index note above still holds — the function body carries the same
    /// predicate and projection, so `idx_group_memberships_agent_live` serves it
    /// index-only exactly as before.
    ///
    /// # The statement stamps `agent_id` as its own principal (migration 236)
    ///
    /// Since migration 236 the definer answers only for the session principal
    /// (or a maintenance session): an application session no longer lists
    /// another agent's memberships by naming its id (backlog fad5a6c4). This
    /// read runs before any stamp exists, so the statement stamps `agent_id`
    /// as `epigraph.principal_id` itself, transaction-locally
    /// (`set_config(..., true)`), and passes the stamped value to the definer.
    /// The definer's argument IS the `set_config` result, so the stamp is in
    /// place before the call. On a pool, or on a connection outside a
    /// transaction, the statement is its own implicit transaction, so the
    /// stamp ends with it. **Inside a caller's transaction it does not**: it
    /// lasts until that transaction or an enclosing savepoint rolls back, so
    /// `Viewer::resolve_conn` tells such a caller to run it in a savepoint it
    /// rolls back. Against a database below 236 the stamp changes nothing.
    ///
    /// The stamp is not an authority (any holder of the application DSN can
    /// set it); what 236 removes is the ambient answer for an agent the
    /// caller did not stamp. Callers pass the principal they are resolving.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor))]
    pub async fn list_live_for_agent<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        agent_id: Uuid,
    ) -> Result<Vec<(Uuid, String)>, DbError> {
        let rows: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT m.group_id, m.role \
               FROM (SELECT set_config('epigraph.principal_id', $1::text, true)::uuid \
                            AS principal) s \
              CROSS JOIN LATERAL public.epigraph_live_memberships(s.principal) m",
        )
        .bind(agent_id)
        .fetch_all(executor)
        .await?;

        Ok(rows)
    }

    /// The TEAM groups `agent_id` may READ through its LIVE human only (owner
    /// decision 2026-11-21, migration 234's `epigraph_readable_teams`, rows
    /// `via = 'operator'`): the read counterpart of D-V3. Teams the agent
    /// itself is a member of are already in [`Self::list_live_for_agent`].
    ///
    /// On a database without migration 234 (SQLSTATE 42883, the function does
    /// not exist) this answers EMPTY and logs once per call: it never adds
    /// authority it cannot verify, and it never breaks every read of a binary
    /// deployed one step ahead of its migration. Inside a caller's transaction
    /// that EMPTY answer leaves the transaction (or its innermost savepoint)
    /// ABORTED: the caller must roll back to a savepoint before its next
    /// statement, whatever this returned.
    ///
    /// # The statement stamps `agent_id` as its own principal (migration 346)
    ///
    /// Since migration 346 the definer answers only for the session principal
    /// (or a maintenance session), as 236's live-membership read does. This
    /// runs inside `Viewer::resolve`, before any stamp exists, so it stamps
    /// `agent_id` for its one statement exactly as
    /// [`Self::list_live_for_agent`] does (`set_config(..., true)`, passed
    /// to the definer as its argument; gone at the statement's end outside a
    /// transaction, and only at a rollback inside one). Against a database
    /// below 346 the stamp changes nothing. Callers pass the principal they
    /// are resolving.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails for any other reason.
    pub async fn list_operator_readable_teams<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        agent_id: Uuid,
    ) -> Result<Vec<Uuid>, DbError> {
        let rows: Result<Vec<Uuid>, sqlx::Error> = sqlx::query_scalar(
            "SELECT t.group_id \
               FROM (SELECT set_config('epigraph.principal_id', $1::text, true)::uuid \
                            AS principal) s \
              CROSS JOIN LATERAL public.epigraph_readable_teams(s.principal) t \
              WHERE t.via = 'operator'",
        )
        .bind(agent_id)
        .fetch_all(executor)
        .await;
        match rows {
            Ok(v) => Ok(v),
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42883") => {
                tracing::warn!(
                    target: "tenancy",
                    agent = %agent_id,
                    "epigraph_readable_teams is missing (migration 234 not applied): an operated \
                     agent reads its own groups only"
                );
                Ok(Vec::new())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Whether `agent_id` holds a live `writer` or `admin` membership of
    /// `group_id`, on `conn`: the same live-membership definer
    /// [`Self::list_live_for_agent`] (and so `Viewer::resolve`) reads, asked
    /// for one group: the CALLER's own write authority over the group a row
    /// lands in, checked live on the write's transaction (a step added to a
    /// group plan, an owner group chosen for a workflow write, the lineage
    /// gate's owner-group writer arm).
    ///
    /// `conn` must be stamped with `agent_id` as its principal (a transaction
    /// stamped from `agent_id`'s own viewer, as every caller's is): since
    /// migration 236 the definer answers only for the session principal, so
    /// asked about any other agent this answers `false` (fail-closed).
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn agent_writes_group_conn(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
        group_id: Uuid,
    ) -> Result<bool, DbError> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM public.epigraph_live_memberships($1) \
              WHERE group_id = $2 AND role IN ('admin', 'writer'))",
        )
        .bind(agent_id)
        .bind(group_id)
        .fetch_one(&mut *conn)
        .await?)
    }

    /// Whether `agent_id` holds a live `admin` membership of `group_id`, on
    /// `conn`: [`Self::get_member_role_conn`]'s strongest live role is
    /// `admin`. A member derived from a role binding (migration 165) is never
    /// an admin (`middleware::group_authz::require_group_admin_conn` in the
    /// API reads the same answer), so a role-bound team's admins are its direct
    /// admin rows.
    ///
    /// As for [`Self::agent_writes_group_conn`], `conn` must be stamped with
    /// `agent_id` as its principal (migration 236); for any other agent the
    /// answer is `false`.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn agent_admins_group_conn(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
        group_id: Uuid,
    ) -> Result<bool, DbError> {
        Ok(Self::get_member_role_conn(&mut *conn, group_id, agent_id)
            .await?
            .as_deref()
            == Some("admin"))
    }

    /// The control `agent_id` holds over `owner_group`, a claim's owner group,
    /// for a write of kind `verb`: the ONE membership answer every claim-control
    /// gate asks ("teams own, writers get credit"; authorship confers nothing).
    /// Read on `conn`, which must be the act's own transaction, stamped from
    /// `agent_id`'s viewer (`agent_id` is the session principal), so the gate
    /// and the write the database then checks see the same state.
    ///
    /// * [`Control::Admin`]: a live `admin` membership
    ///   ([`Self::agent_admins_group_conn`]'s answer) AND the session's stamp
    ///   writes the group ([`Self::session_can_write_group_conn`]), so an admin
    ///   is always also a writer, and a membership granted after the stamp is
    ///   not counted (the write would be refused by row security).
    /// * [`Control::Writer`] for [`ControlVerb::Content`]: a live `admin` or
    ///   `writer` membership, direct or role-derived
    ///   ([`Self::agent_writes_group_conn`]), AND the stamp writes the group:
    ///   exactly what `claims_tenancy`'s `WITH CHECK` admits.
    /// * [`Control::Writer`] for [`ControlVerb::Label`]: the above, OR the
    ///   group is one of the session principal's operator's teams that
    ///   migration 392 admits a label write in
    ///   (`epigraph_session_operator_teams(NULL)`, the classes its claims
    ///   UPDATE policy passes). Asked only when `agent_id` IS the session
    ///   principal, since that definer answers for the principal alone.
    /// * `None` otherwise. The world and seed groups are memberless, so their
    ///   claims give `None` to every caller.
    ///
    /// The answer is the CALLER's, never the login's: a session that bypasses
    /// row security (`epigraph_bypass()`: the maintenance login, or a server
    /// run on a superuser DSN as the single-machine quickstart does) gets the
    /// same answer as the application role. On such a session this gate is
    /// the only owner-group check the act meets, since row security admits
    /// every write there.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn owner_group_control_conn(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
        owner_group: Uuid,
        verb: ControlVerb,
    ) -> Result<Option<Control>, DbError> {
        let (role, stamp_writes, operator_team): (Option<String>, bool, bool) = sqlx::query_as(
            "SELECT (SELECT m.role FROM public.epigraph_live_memberships($1) m \
                          WHERE m.group_id = $2 \
                          ORDER BY CASE m.role WHEN 'admin' THEN 0 WHEN 'writer' THEN 1 \
                                   ELSE 2 END \
                          LIMIT 1), \
                        $2 = ANY(public.epigraph_writable_groups()::uuid[]), \
                        CASE WHEN $3 AND $1 = public.epigraph_principal_id() \
                             THEN $2 = ANY(public.epigraph_session_operator_teams(NULL::text[])) \
                             ELSE false END",
        )
        .bind(agent_id)
        .bind(owner_group)
        .bind(verb == ControlVerb::Label)
        .fetch_one(&mut *conn)
        .await?;
        Ok(control_from(role.as_deref(), stamp_writes, operator_team))
    }

    /// The team-scoped authority answer for ONE `(group_id, agent_id)` pair,
    /// on `conn` (migration 431's `epigraph_team_authority`): whether the
    /// agent is a live writer or admin of the group and who its live operator
    /// is. Answered only when `conn`'s session principal is a registered
    /// team-authority reader (the host resolver) or a live admin of
    /// `group_id`; anyone else gets [`TeamAuthorityOutcome::Refused`].
    ///
    /// Every call writes one `team_authority.read` audit row on `conn`, the
    /// refusal included, so the CALLER must commit the transaction on both
    /// outcomes: a dropped transaction rolls the audit back.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails, or if the definer answers a role
    /// this build does not know.
    pub async fn team_authority_conn(
        conn: &mut sqlx::PgConnection,
        group_id: Uuid,
        agent_id: Uuid,
    ) -> Result<TeamAuthorityOutcome, DbError> {
        let (role, live_operator): (String, Option<Uuid>) = sqlx::query_as(
            "SELECT role, live_operator FROM public.epigraph_team_authority($1, $2)",
        )
        .bind(group_id)
        .bind(agent_id)
        .fetch_one(&mut *conn)
        .await?;
        let (writer, admin) = match role.as_str() {
            "refused" => return Ok(TeamAuthorityOutcome::Refused),
            "admin" => (true, true),
            "writer" => (true, false),
            "reader" | "none" => (false, false),
            other => {
                return Err(DbError::InvalidData {
                    reason: format!("epigraph_team_authority answered an unknown role {other:?}"),
                })
            }
        };
        Ok(TeamAuthorityOutcome::Answered(TeamAuthority {
            writer,
            admin,
            live_operator,
        }))
    }

    /// How many REVOKED membership rows `agent_id` holds, read through the
    /// policy's OWN-ROW arm.
    ///
    /// # The discriminator a provisioning mint must consult first
    ///
    /// Migration 077's `epigraph_ensure_personal_group` ended in `ON CONFLICT
    /// (group_id, agent_id, epoch) DO UPDATE SET revoked_at = NULL, role =
    /// 'admin'`: called for an agent that already held a revoked row in its
    /// personal group, it REVIVED that admin membership. So "this agent cannot
    /// see its personal group" did not on its own license a mint — "never
    /// provisioned" and "deliberately revoked" both look like that — and this
    /// count is what tells them apart: `0` means there is no revoked row. Since
    /// migration 105 the function refuses a revoked row itself; this read is
    /// how a caller learns WHY before it asks. (A live `reader` row is the other thing the same
    /// `DO UPDATE` would silently change; it is live, so the personal group is
    /// visible to a stamped caller and never reaches the mint branch at all.)
    ///
    /// # The connection MUST be stamped with `agent_id` as its principal
    ///
    /// Migration 077's `group_memberships_tenancy` `USING` carries the arm
    /// `agent_id = epigraph_principal_id()`, which admits an agent's own rows
    /// whatever their state and whatever the session's group set — including an
    /// EMPTY one, which is exactly what `ScopedPool::begin_as` stamps from the
    /// viewer `Viewer::resolve` returns for an agent with no live membership.
    /// MEASURED as `epigraph_app` (`rolbypassrls = false`) on a database
    /// migrated 001→head, for an agent whose only membership had been revoked:
    ///
    /// ```text
    /// unstamped                          own rows (any state) = 0   <- blind
    /// principal-only stamp, no groups    own rows (any state) = 1
    ///                                    own REVOKED rows     = 1
    /// principal-only stamp, OTHER agent  that agent's rows    = 0
    /// ```
    ///
    /// The consumer's end-to-end arm (revoke the ingest system agent's
    /// membership, call `store_workflow`, re-read `revoked_at`) is
    /// `scripts/e2e/probe-unit-e.sh`'s REVOKED arm.
    ///
    /// Unstamped it returns `0` for EVERY agent — wrong in exactly the direction
    /// that re-opens the revival — so it takes a connection, never a pool, and
    /// the caller owns the stamp.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    #[instrument(skip(conn))]
    pub async fn count_own_revoked_rows_conn(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
    ) -> Result<i64, DbError> {
        let (n,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM group_memberships \
              WHERE agent_id = $1 AND revoked_at IS NOT NULL",
        )
        .bind(agent_id)
        .fetch_one(&mut *conn)
        .await?;
        Ok(n)
    }

    /// The id of `agent_id`'s personal group (`did:epigraph:personal:<uuid>`) as
    /// THIS connection can see it — a pure read that never mints.
    ///
    /// `ClaimRepository::personal_group_of` is the read-first-then-mint twin;
    /// this is the half of it that cannot write. On a connection stamped from the
    /// agent's own viewer, `None` means the agent holds no LIVE membership of its
    /// personal group (`groups_tenancy` admits a group through `id =
    /// ANY(session_groups)`, or to its creator only while the roster admits them
    /// — migration 092). It does NOT mean the group does not exist: pair it with
    /// [`Self::count_own_rows_any_state_conn`] before treating `None` as "never
    /// provisioned".
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    #[instrument(skip(conn))]
    pub async fn visible_personal_group_conn(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
    ) -> Result<Option<Uuid>, DbError> {
        let id: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM groups WHERE did_key = 'did:epigraph:personal:' || $1::text",
        )
        .bind(agent_id)
        .fetch_optional(&mut *conn)
        .await?;
        Ok(id)
    }

    /// Whether THIS connection's stamp may write rows owned by `group_id`:
    /// `group_id = ANY(epigraph_writable_groups())`, evaluated on the caller's
    /// own connection — a pure read that never mints.
    ///
    /// It is the exact question migration 077's `WITH CHECK (owner_group_id =
    /// ANY(epigraph_writable_groups()))` will ask of every row the caller then
    /// writes on the same connection, asked BEFORE the first write so a refusal
    /// can be reported with nothing written. It reads no table: the answer comes
    /// from the `epigraph.writable_group_ids` GUC the stamp set (migration 067),
    /// so a live `reader` membership answers `false`, and an UNSTAMPED
    /// connection answers `false` for every group (the function is `{}` without
    /// the GUC) — it fails closed.
    ///
    /// It deliberately takes a connection and not a `Viewer`: a `Viewer`'s
    /// `writable_groups()` is the set a stamp was COMPUTED from, while this asks
    /// the set the connection actually CARRIES, which is what the `WITH CHECK`
    /// evaluates.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    #[instrument(skip(conn))]
    pub async fn session_can_write_group_conn(
        conn: &mut sqlx::PgConnection,
        group_id: Uuid,
    ) -> Result<bool, DbError> {
        let writable: bool =
            sqlx::query_scalar("SELECT $1 = ANY(public.epigraph_writable_groups()::uuid[])")
                .bind(group_id)
                .fetch_one(&mut *conn)
                .await?;
        Ok(writable)
    }

    /// Whether `edges_tenancy`'s WITH CHECK admits, on this connection, a row
    /// owned by `group_id`: a privileged session (`epigraph_bypass()`, the
    /// maintenance or harness login), or [`Self::session_can_write_group_conn`].
    /// `add_step` asks it to decide whether a public plan's `executes` edge
    /// (owned by the plan's group since migration 413) needs migration 414's
    /// definer: only a session this answers `false` for does. Migration 392's
    /// operator-team INSERT arm is NOT asked, so an operated agent that does
    /// not write the group itself goes through the definer, which re-checks
    /// its workflow authority.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    #[instrument(skip(conn))]
    pub async fn session_admits_group_write_conn(
        conn: &mut sqlx::PgConnection,
        group_id: Uuid,
    ) -> Result<bool, DbError> {
        let admits: bool = sqlx::query_scalar(
            "SELECT public.epigraph_bypass() \
                 OR $1 = ANY(public.epigraph_writable_groups()::uuid[])",
        )
        .bind(group_id)
        .fetch_one(&mut *conn)
        .await?;
        Ok(admits)
    }
}

/// [`GroupMembershipRepository::owner_group_control_conn`]'s decision over the
/// three facts its one statement reads (kept pure so the rule is unit-tested).
/// No fact about the session's login enters it.
fn control_from(role: Option<&str>, stamp_writes: bool, operator_team: bool) -> Option<Control> {
    match role {
        Some("admin") if stamp_writes => Some(Control::Admin),
        Some("admin" | "writer") if stamp_writes => Some(Control::Writer),
        _ if operator_team => Some(Control::Writer),
        _ => None,
    }
}

#[cfg(test)]
mod control_tests {
    use super::{control_from, Control};

    #[test]
    fn control_follows_the_live_role_and_the_stamp() {
        assert_eq!(
            control_from(Some("admin"), true, false),
            Some(Control::Admin)
        );
        assert_eq!(
            control_from(Some("writer"), true, false),
            Some(Control::Writer)
        );
        assert_eq!(control_from(Some("reader"), true, false), None);
        assert_eq!(control_from(None, true, false), None);
        // A live membership the stamp does not carry is no control.
        assert_eq!(control_from(Some("admin"), false, false), None);
        assert_eq!(control_from(Some("writer"), false, false), None);
        // 392's operator-team grant: a writer for labels, never an admin.
        assert_eq!(control_from(None, false, true), Some(Control::Writer));
        assert_eq!(
            control_from(Some("reader"), false, true),
            Some(Control::Writer)
        );
    }

    #[test]
    fn an_admin_also_holds_writer() {
        assert!(Control::Writer.admits(Some(Control::Admin)));
        assert!(Control::Writer.admits(Some(Control::Writer)));
        assert!(!Control::Admin.admits(Some(Control::Writer)));
        assert!(!Control::Writer.admits(None));
        assert!(Control::Admin.admits(Some(Control::Admin)));
    }
}

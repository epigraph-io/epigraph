//! A command that runs as one named agent (backlog d24cfff7).
//!
//! The connection is the application login in `DATABASE_URL`, and every
//! statement runs on a connection stamped with that agent's viewer, as an HTTP
//! route's does. Nothing here reads a maintenance DSN. The command sees what
//! the agent may see and writes what the agent may write.
//!
//! The gates below are the ones `epigraph-api`'s `routes/experiment_loop.rs`
//! makes on the same steps: a read needs the hypothesis readable, a write
//! needs its owning group in the agent's writable set, and what the agent
//! cannot read is reported exactly as what does not exist. A run without a
//! hypothesis is decided by its own group. The gates are the command's own
//! check, so they hold on any login; row security stands behind them on the
//! application login.

use epigraph_db::visibility::Viewer;
use epigraph_db::{
    ClaimRepository, DbError, ExperimentRepository, ExperimentResultRepository, ScopedPool,
    ScopedRead, ScopedTx, SessionGucMode,
};
use sqlx::PgConnection;
use uuid::Uuid;

/// Why a gate did not admit the agent.
#[derive(Debug, thiserror::Error)]
pub enum GateError {
    /// No such row, or one the agent cannot read: one answer for both.
    #[error("{entity} {id} not found")]
    NotFound { entity: &'static str, id: Uuid },
    /// The agent may read the hypothesis, or the experiment of a run without
    /// one, and not write it.
    #[error(
        "agent {agent} holds no admin or writer membership in the group that owns {entity} \
         {id}; nothing was written"
    )]
    NotWritable {
        agent: Uuid,
        entity: &'static str,
        id: Uuid,
    },
    #[error(transparent)]
    Db(#[from] DbError),
}

/// What a command does with the hypothesis it reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

/// The application login, acting as one agent.
pub struct AgentSession {
    scoped: ScopedPool,
    agent: Uuid,
    viewer: Viewer,
}

impl AgentSession {
    /// Connect to `DATABASE_URL` in the mode `EPIGRAPH_SESSION_GUC_MODE`
    /// names, and resolve `agent`'s viewer.
    ///
    /// # Errors
    /// `DATABASE_URL` is unset, the connection fails, or the session settings
    /// do not hold.
    pub async fn from_env(agent: Uuid) -> Result<Self, Box<dyn std::error::Error>> {
        let url = std::env::var("DATABASE_URL").map_err(|_| {
            "DATABASE_URL not set; this command runs as --agent-id on the application login in it"
        })?;
        let mode = SessionGucMode::from_env(
            std::env::var("EPIGRAPH_SESSION_GUC_MODE")
                .unwrap_or_default()
                .as_str(),
        );
        Ok(Self::connect(&url, mode, agent).await?)
    }

    /// [`Self::from_env`] with the connection named by the caller.
    ///
    /// # Errors
    /// The connection fails, or the session settings do not hold.
    pub async fn connect(url: &str, mode: SessionGucMode, agent: Uuid) -> Result<Self, DbError> {
        let scoped = ScopedPool::connect(url, mode).await?;
        if mode == SessionGucMode::Session {
            scoped.probe_session_gucs().await?;
        }
        let viewer = Viewer::resolve(scoped.inner(), agent).await?;
        Ok(Self {
            scoped,
            agent,
            viewer,
        })
    }

    /// The agent the command runs as, and the author of what it writes.
    #[must_use]
    pub fn agent(&self) -> Uuid {
        self.agent
    }

    #[must_use]
    pub fn viewer(&self) -> &Viewer {
        &self.viewer
    }

    /// A connection to read on, stamped with the agent's viewer.
    ///
    /// # Errors
    /// No connection, or the stamp fails.
    pub async fn read(&self) -> Result<ScopedRead<'_>, DbError> {
        self.scoped.read_as(&self.viewer).await
    }

    /// A transaction to write in, stamped with the agent's viewer.
    ///
    /// # Errors
    /// No connection, or the stamp fails.
    pub async fn begin(&self) -> Result<ScopedTx<'_>, DbError> {
        self.scoped.begin_as(&self.viewer).await
    }

    fn admit(
        &self,
        (entity, id): (&'static str, Uuid),
        owner: Uuid,
        access: Access,
    ) -> Result<(), GateError> {
        if access == Access::Write && !self.viewer.writable_groups().contains(&owner) {
            return Err(GateError::NotWritable {
                agent: self.agent,
                entity,
                id,
            });
        }
        Ok(())
    }

    /// Admit `access` to hypothesis `id`.
    ///
    /// # Errors
    /// [`GateError`].
    pub async fn require_hypothesis(
        &self,
        conn: &mut PgConnection,
        id: Uuid,
        access: Access,
    ) -> Result<(), GateError> {
        let (_author, owner) = ClaimRepository::write_target_of(&mut *conn, &self.viewer, id)
            .await?
            .ok_or(GateError::NotFound {
                entity: "hypothesis",
                id,
            })?;
        self.admit(("hypothesis", id), owner, access)
    }

    /// Admit a write to experiment `id`; returns its hypothesis, `None` for a
    /// run without one (migration 494), whose own group decides.
    ///
    /// # Errors
    /// [`GateError`]; an experiment on an unreadable hypothesis is not found.
    pub async fn require_experiment(
        &self,
        conn: &mut PgConnection,
        id: Uuid,
    ) -> Result<Option<Uuid>, GateError> {
        let (hypothesis, owner) =
            ExperimentRepository::hypothesis_target_of(&mut *conn, &self.viewer, id, None)
                .await?
                .ok_or(GateError::NotFound {
                    entity: "experiment",
                    id,
                })?;
        self.admit(
            subject(hypothesis, ("experiment", id)),
            owner,
            Access::Write,
        )?;
        Ok(hypothesis)
    }

    /// Admit a write to result `id`; returns its experiment and hypothesis
    /// (`None` for a run without one).
    ///
    /// # Errors
    /// [`GateError`]; a result on an unreadable hypothesis is not found.
    pub async fn require_result(
        &self,
        conn: &mut PgConnection,
        id: Uuid,
    ) -> Result<(Uuid, Option<Uuid>), GateError> {
        let missing = || GateError::NotFound {
            entity: "result",
            id,
        };
        let experiment = ExperimentResultRepository::get(&mut *conn, id)
            .await?
            .ok_or_else(missing)?
            .experiment_id;
        let (hypothesis, owner) = ExperimentRepository::hypothesis_target_of(
            &mut *conn,
            &self.viewer,
            experiment,
            Some(id),
        )
        .await?
        .ok_or_else(missing)?;
        self.admit(
            subject(hypothesis, ("experiment", experiment)),
            owner,
            Access::Write,
        )?;
        Ok((experiment, hypothesis))
    }
}

/// What a refused write names: the hypothesis, or `run` when there is none.
fn subject(hypothesis: Option<Uuid>, run: (&'static str, Uuid)) -> (&'static str, Uuid) {
    hypothesis.map_or(run, |h| ("hypothesis", h))
}

/// The agent a command was told to run as.
///
/// `--agent-id` is a global option, which clap cannot mark required; this
/// gives its absence clap's own usage error.
#[must_use]
pub fn require_agent_id<C: clap::CommandFactory>(agent: Option<Uuid>) -> Uuid {
    agent.unwrap_or_else(|| {
        C::command()
            .error(
                clap::error::ErrorKind::MissingRequiredArgument,
                "--agent-id <UUID> (or EPIGRAPH_AGENT_ID) is required: the command runs as that \
                 agent",
            )
            .exit()
    })
}

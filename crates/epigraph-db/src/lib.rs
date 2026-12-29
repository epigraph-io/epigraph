//! `epigraph-db`: Database access layer for EpiGraph
//!
//! This crate provides PostgreSQL repository implementations for all EpiGraph domain entities.
//!
//! # Architecture
//!
//! - **Pool Management**: Connection pooling with `sqlx::PgPool`
//! - **Repository Pattern**: Each domain entity has a dedicated repository
//! - **Query checking**: only a minority of statements (under one in ten) use
//!   the compile-time-checked `sqlx::query!` family. Most are runtime
//!   `sqlx::query` / `query_as` / `query_scalar` calls, because
//!   `Viewer::splice` / `splice_write` produce runtime SQL that a macro's
//!   fixed literal cannot take, and because many statements are assembled
//!   dynamically. A runtime statement is checked only when it runs, at best by
//!   a DB-backed test that exercises it (coverage is partial); see the crate
//!   README for when to prefer a macro.
//! - **Error Handling**: Comprehensive error types with context
//!
//! # Usage
//!
//! ```rust,no_run
//! use epigraph_db::{create_pool, AgentRepository};
//! use epigraph_core::Agent;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // Create connection pool
//!     let pool = create_pool("postgres://user:pass@localhost/epigraph").await?;
//!
//!     // Create an agent
//!     let agent = Agent::new([0u8; 32], Some("Alice".to_string()));
//!     let created = AgentRepository::create(&pool, &agent).await?;
//!
//!     // Retrieve the agent
//!     let retrieved = AgentRepository::get_by_id(&pool, created.id).await?;
//!     assert!(retrieved.is_some());
//!
//!     Ok(())
//! }
//! ```
//!
//! # Repository Modules
//!
//! - [`AgentRepository`]: Agents who make claims
//! - [`ClaimRepository`]: Epistemic assertions with truth values
//! - [`EvidenceRepository`]: Supporting evidence for claims
//! - [`ReasoningTraceRepository`]: Logical derivation paths
//! - [`EdgeRepository`]: LPG-style flexible relationships
//! - [`LineageRepository`]: Recursive CTE-based claim provenance queries
//!
//! # Database Schema
//!
//! The schema follows a hybrid approach:
//! - **Core tables**: agents, claims, evidence, reasoning_traces (fixed schema)
//! - **LPG extensions**: labels, properties (JSONB), edges table (flexible schema)
//! - **DAG support**: trace_parents junction table for reasoning chains
//!
//! All migrations are in `/migrations/` and should be run with `sqlx migrate run`.

pub mod authored_act;
pub mod bba_write_outcome;
pub mod corroborated_act;
pub mod errors;
pub mod label_validation;
pub mod operator_binding;
pub mod pool;
pub mod refusal_codes;
pub(crate) mod relation_types;
pub mod repos;
pub mod signer_admission;
pub mod vector_literal;
pub mod visibility;

// Re-export primary types
//
// `access_control` is gone (PR-14). It defined `check_content_access` /
// `batch_check_content_access` / `ContentAccess`, the post-fetch pass that
// blanked a row's content AFTER a viewer-filtered read had already returned
// it. The `COARSE_EDGE_TYPES` constant it re-exported left with
// `repos::structural` and the structural-features route (backlog a9ef44ac).
pub use authored_act::{
    authored_act_only_refusal, is_act_only_authored, AUTHORED_ACT_ONLY_CODE,
    AUTHORED_ACT_ONLY_REFUSAL, AUTHORED_RELATIONSHIP,
};
pub use corroborated_act::{
    corroborated_act_only_refusal, is_act_only_corroborated, CORROBORATED_ACT_ONLY_CODE,
    CORROBORATED_ACT_ONLY_REFUSAL, CORROBORATED_RELATIONSHIP,
};
pub use errors::{
    bulk_claims_refusal, is_lock_conflict, lock_conflict_refusal, names_lock_conflict, DbError,
    RefusalKind, BULK_CLAIMS_RETRY, DEADLOCK_RETRY, LOCK_CONFLICT_DETAIL, LOCK_CONFLICT_RETRY,
    OPERATOR_LINK_FIX, OPERATOR_LINK_REQUIRED, OPERATOR_SCOPE_REFUSED, PERSONAL_GROUP_NOT_OWNED,
    PERSONAL_MEMBERSHIP_REVOKED, ROLE_HOLDER_REQUIRED,
};
pub use label_validation::{
    check_label_bounds, reject_unexpanded_labels, MAX_LABELS_PER_CLAIM, MAX_LABEL_CHARS,
};
pub use pool::{
    apply_statement_timeout, assert_maintenance_privilege, create_pool, create_pool_with_options,
    lower_local_statement_timeout, maintenance_database_url, maintenance_verdict,
    probe_maintenance_privilege, probe_maintenance_privilege_conn,
    request_unit_maintenance_dsn_check, resolve_maintenance_url, stamp_transaction_as,
    MaintenanceConn, MaintenanceDsnSource, MaintenancePrivilege, MaintenanceSession,
    MaintenanceVerdict, ScopedConn, ScopedPool, ScopedPoolOptions, ScopedRead, ScopedTx,
    SessionGucMode, ACCESS_RECORDER_GUC, MAINTENANCE_DATABASE_URL, MAINTENANCE_SURFACE_NOT_SERVED,
    REQUEST_UNIT_HOLDS_MAINTENANCE_DSN,
};
pub use refusal_codes::{
    caller_refusal_code, supersede_refusal_code, CALLER_REFUSAL_CODES, SUPERSEDE_REFUSAL_CODES,
};
pub use repos::bug_report::{BugReportInput, BugReportReceipt, BugReportRepository, BugReportRow};
pub use repos::declared_edge::{DeclaredEdge, EdgeOrigin, UNSETTLED_EDGE_REFUSAL};
pub use repos::person_team_group::{
    AcceptedInvitation, MyGroup, MyInvitation, PersonTeamGroupRepository, INVITATION_ROLES,
};
pub use repos::plan_kept_link::PlanKeptLink;
pub use repos::system_agent::is_reserved_author_key;
pub use repos::write_record::{
    CallRecord, WriteActor, WriteCredential, WriteRecord, REST_TRANSPORT,
};
pub use repos::AddMemberOutcome;
pub use repos::ElevatedAccess;
pub use repos::HypothesisRepository;
pub use repos::PolicyRepository;
pub use repos::SpeaksFor;
pub use repos::{admin_act, AdminActRepository, AdminActRow};
pub use repos::{
    agent_disclosure, disclosure_lateral_sql, redact_agent, AgentDisclosureRepository, Disclosure,
};
pub use repos::{
    agent_identity, AgentIdentityRepository, IdentityRegistered, IdentityRegistration, PromptBlob,
    PromptBlobRead, PromptFile, PromptHistoryCursor, PromptHistoryEntry, PromptHistoryIndexEntry,
    PromptHistoryPage, PromptSnapshot, PromptSnapshotIndex, PROMPT_HISTORY_PAGE_MAX,
};
pub use repos::{
    agent_lookup, authored_by, AgentAuthorship, AgentCard, AgentKind, AgentLookupRepository,
    AgentNameMatch, AgentRef, AgentSearchHit, AuthorNode, AuthorRef, AuthoredBy,
    AuthoredByRepository, CardCounts, CardRole, Corroboration, Filer, FindAgentQuery,
    FindAgentResult, Ingester, LiteratureAuthorship, MatchTier, PaperAuthor, PaperAuthorship,
    PaperIngest, PaperRef, PromptSnapshotAt, PromptSnapshotAudience, PROMPT_SNAPSHOT_AUDIENCE,
};
pub use repos::{
    candidate_state, CandidateDecision, CandidateKind, CandidateQueueRow, CandidateStateRepository,
    DecidedEdge, LiveTwin, RestoredLink, UncommittedRows,
};
pub use repos::{
    carries_dedup_identity_key, claim_is_sealed_conn, claim_sealed_code, either_sealed_conn,
    is_telemetry_shaped, refuse_challenge_of_unopened_conn, reserved_edge_property_refusal,
    unreadable_parts_left_out, withhold_link_words_conn, withhold_patched_link_words_conn,
    workflow_refusal, workflow_source_edge_refusal, workflow_undo_needs_own_sign_in,
    ActivityRepository, AdminClaimAction, AdminClaimWrite, AdminToken, AgentKeyRepository,
    AgentKeyRow, AgentPublicProfile, AgentRepository, AlternativePairRow, AlternativeSetRepository,
    AnalysisRecord, AnalysisRepository, AssertionNonceRepository, AttestedKeyRow, AuthorOperator,
    BackfillText, BehavioralExecutionRepository, BehavioralExecutionRow, BeliefBoundedClaimHit,
    BeliefSort, BetaTrackInput, ChallengeRepository, ChallengeRow, ClaimBeliefColumns,
    ClaimDispute, ClaimEmbeddingHit, ClaimEncryptionRepository, ClaimEncryptionRow,
    ClaimListFilter, ClaimNeighbor, ClaimNeighborBetpRow, ClaimRepository, ClaimSortField,
    ClaimSortOrder, ClaimSummary, ClaimThemeRepository, ClaimThemeRow, ClaimVectorRepository,
    ClaimVersionRepository, ClaimVersionRow, CommunityRepository, ConsolidateEdgeMigration,
    ConsolidateMode, ConsolidateResult, ContextRepository, Control, ControlVerb, CorpusCounts,
    CorpusStatsRepository, CounterfactualRepository, CounterfactualRow, CreatedWindow,
    DatasetEvidence, DecideOutcome, DedupRepair, DedupReversal, DedupRevert, DerivationEvidence,
    DeviationReasonSummary, DivergenceRepository, DuplicateProvenance, EdgeEncryptionRepository,
    EdgeEncryptionRow, EdgeRepository, EdgeTenancy, EmbeddingPage, EmbeddingSeedScope,
    EmbeddingSpace, EntityRepository, EntityRow, EntityTypeEntry, EntityTypeRepository,
    EpistemicEdgePairRow, EventAfter, EventCursor, EventLogCursor, EventPage, EventQuery,
    EventRepository, EventRow, EvidenceAtTimeRow, EvidenceClaimLink, EvidenceDetailRow,
    EvidenceDirection, EvidenceEdge, EvidenceEdgeRow, EvidenceEncryptionRepository,
    EvidenceEncryptionRow, EvidenceListFilter, EvidenceListRow, EvidenceRepository,
    EvidenceSearchResult, EvidenceTenancy, EvidenceToEmbed, EvolveStepResult, ExperimentRepository,
    ExperimentResultRepository, ExperimentResultRow, ExperimentRow, FactorRepository,
    FigureClaimSearchResult, FlatPage, FlatRanking, FlatWorkflowClaim, FrameClaimBeliefHit,
    FrameRepository, GapChallengeRow, GoalMatchCandidate, GraphExpansionHit, GraphViewRepository,
    GroundedNeighbor, GroupKeyEpochRepository, GroupMembershipRepository, GroupRepository,
    GroupRow, HeldClaim, HierarchicalOutcomeCounters, HierarchicalOutcomeRecord,
    HierarchicalOutcomeResult, HierarchicalWorkflowRow, HybridCandidates, HybridHit, HybridPage,
    IncidentEdgeTenancy, IndexCounts, InstanceAdminRepository, InstanceAdminRow, KeyEpochRow,
    LabelQuery, LearningEventRepository, LearningEventRow, LevelAndSourceType, LineageHead,
    LineageRepository, MarkedDuplicate, MarkedDuplicateRow, MarkedDuplicates,
    MassFunctionRepository, MatchCandidateRepo, MatchCandidateRow, MembershipRow, MentionRow,
    MethodCapability, MethodEvidenceStrength, MethodFailureModes, MethodForCapability,
    MethodRecord, MethodRepository, MethodSearchResult, MethodSourcePaper, MethodUsageExample,
    MissingClaim, MovedBba, NearestClaimHit, NeighbourhoodThemeCoverage, NewAnalysis,
    NewHierarchicalOutcomeReport, NewRecallEvent, NonceConsumption, OAuthClientRepository,
    OAuthClientRow, OperatorLink, OperatorLinkOutcome, OwnRecallFilter, PaperRepository, PaperRow,
    PatchClaimDiff, PatchClaimInput, PerspectiveRepository, ProfileVisibility,
    ProfileVisibilitySet, PromotionStanding, ProvenanceChain, ProvenanceChainRepository,
    ProvenanceEdge, ProvenanceLogRow, ProvenanceNode, ProvenanceRepository, PublishedExperiment,
    ReasoningTraceRepository, RecallEventRepository, RecallEventRow, RefreshCheck,
    RefreshRevokeReason, RefreshRotateOutcome, RefreshTokenRepository, RefreshTokenRow,
    RegisteredSpace, ReportByAnother, ReporterStanding, ResolutionPlan, ResolutionRepository,
    ResolutionSubject, ResolutionView, ResolvedStep, RetiredLinkOutcome, Retraction, RevokeOutcome,
    RevokedAccessTokenRepository, RoleAgentRunGate, RotateOutcome, ScopedBeliefRepository,
    ScoredHierarchicalWorkflowRow, SecurityEventRepository, SecurityEventRow, SemanticFlatPage,
    SemanticSelectedClaim, SheafRepository, SortDirection, SupersedeActor, SupersedeCause,
    SupersedeEdgeMigration, SupersedeTool, SweepCandidate, TeamAuthority, TeamAuthorityOutcome,
    TenancyPrecondition, ThemeMemberRow, ThemeSummaryRow, TraceProvenanceStep, TripleRepository,
    TripleRow, UnmarkedDuplicate, WebhookSubscriptionRepository, WebhookSubscriptionRow,
    WorkflowExecutionRepository, WorkflowExecutionRow, WorkflowGoalEmbeddingHit, WorkflowListRow,
    WorkflowPlanToShare, WorkflowRecallResult, WorkflowReferenceRow, WorkflowRepository,
    WorkflowRowOutcome, WorkflowRunRepository, WorkflowRunRow, CLAIM_SEALED,
    DEDUP_IDENTITY_KEY_RESERVED, DEDUP_IDENTITY_SETTING, DUPLICATE_IDENTITY_PROPERTY,
    DUPLICATE_IDENTITY_RELATIONSHIP, EXPANSION_RELATIONSHIPS, NOT_EMBED_OPTED_OUT_PLAN_CLAIM,
    PROPERTIES_WITHHELD_KEY, PROPERTIES_WITHHELD_NOTICE, PRUNABLE_EVENT_TYPES, REASON_WITHHELD_KEY,
    REASON_WITHHELD_NOTICE, RESERVED_EDGE_PROPERTIES, RETIRED_KIND_RETRACTION,
    RETRACTED_BY_RELATIONSHIP, RETRACTION_PROPERTY, SEALED_LINK_PROPERTIES,
    SUPERSEDE_ACT_KEY_RESERVED, SUPERSEDE_ACT_PROPERTY, SUPERSEDE_ACT_SETTING, SUPERSEDE_ACT_TOOLS,
    TEXT_LOCK_HOLDER,
};
pub use repos::{
    create_ingest_author_edge_if_absent_conn, AuthorNameCorrection, AuthorRecord,
    IngestAuthorRepository, MayCredit, AUTHOR_NAME_FIELD, AUTHOR_ORCID_FIELD,
};
pub use repos::{
    create_ingest_written_edge_if_absent_conn, credited_agent_end, ingest_only_edge_refusal,
    ingest_written, ingest_written_by_sql, ingest_written_edge_sql, is_agent_attribution,
    record_author_replacement_signed_conn, same_ingest_sql, without_ingest_marker,
    ClaimIngestRecord, ClaimIngestRepository, ClaimIngests, CreditedEnd, AGENT_ATTRIBUTION_REFUSAL,
    AGENT_SOURCE_AUTHORSHIP, AGENT_TARGET_AUTHORSHIP, AUTHOR_REPLACEMENT_RELATIONSHIP,
    CREATED_CLAIM_PROPERTY, INGESTED_BY_PROPERTY, INGEST_AUTHORSHIP_SETTING, INGEST_ONLY_REFUSAL,
    INGEST_RECORD_KEYS_RESERVED, INGEST_RECORD_RELATIONSHIP, INGEST_WRITTEN_BY_FIELD,
    INGEST_WRITTEN_KEY_RESERVED, INGEST_WRITTEN_PROPERTY, INGEST_WRITTEN_SETTING,
    INGEST_WRITTEN_SHAPES, OPERATED_BY_REFUSAL, OPERATED_BY_RELATIONSHIP,
};
pub use repos::{evidence_embedding_text, EMBEDDED_EVIDENCE_TYPE};
pub use repos::{
    preview_refusal, AuthorOutcome, ChoiceResolution, DefaultGroupSetting, DocumentOutcome,
    NarrowOutcome, NarrowRun, NarrowTo, PrivateReason, ResolvedWriteDecl, TeamWriteGrant,
    VisibilityActOutcome, WriteTenancyReport,
};
pub use repos::{
    record_standing_refusal, AssertedCredential, CeremonyTicket, Confirmation, ElevationCeremony,
    EndReason, LiveElevation, Redemption, StandingCeremony, TicketMode, TicketPasskey,
};
pub use repos::{ActConfirmation, AdminActCeremony, CeremonyAct, ProposedAct};
pub use repos::{
    AdminScopeArmingCache, AdminScopeChange, AdminScopeEnforcement, AdminScopeState,
    AdminScopeSwitch,
};
pub use repos::{AtomicityScreenRepository, ScreenPopulation, ScreenRow};
pub use repos::{AuthorNaming, AuthorNamingFacts};
pub use repos::{
    CeremonyEnrollment, EnrollmentAnchor, PasskeyCeremony, PendingEnrollment, VerifiedPasskey,
};
pub use repos::{
    ChainFault, CreatedRun, NewRun, RevisedRun, RunChain, RunFields, RunRecording, RunRepository,
    RunRevision, RunRow, RUN_KINDS,
};
pub use repos::{ClaimWithdrawalRepository, NewClaimWithdrawal, ReviveOutcome, WITHDRAWAL_KIND};
pub use repos::{CompromisedRevoke, PasskeyEnrollmentRow, PasskeyRepository, PasskeyRow};
pub use repos::{CountersignDecision, CountersignRepository, CountersignedRow};
pub use repos::{
    DelegationLive, RunTokens, SignerAgentType, KEY_KIND_SEED_DERIVED, RUN_TOKENS_ENV,
};
pub use repos::{
    EmbeddingSpaceAudit, EmbeddingSpaceRepository, EmbeddingSpaceRow, StoredSpace,
    DEFAULT_EMBEDDING_SPACE, OFFLINE_EMBEDDING_SPACE,
};
pub use repos::{
    IngestAssertedClaimRow, PaperAuthorEdge, PaperAuthorListing, PaperIngestPrincipal,
    AUTHORED_EXPLICIT_KEY, AUTHORED_INGESTED_BY_KEY, AUTHORED_NAME_KEY, AUTHORED_PENDING_KEY,
    AUTHORED_REPLACES_KEY, AUTHORED_REPLACES_KEY_RESERVED,
};
pub use repos::{PortabilityFilter, PortabilityMarker, StoredPortability};
pub use repos::{RoleAssignmentRepository, RoleAssignmentRow};
pub use repos::{SystemAgentLookup, SystemAgentRepository, SystemAgentRole};
pub use repos::{CLIENT_ALLOWLIST_BINDING, HUMAN_OPERATOR_BINDING, LIVE_LINK_BINDING};
pub use repos::{INGEST_AUTHORS_PROPERTY, INGEST_RECORD_SETTING, MAX_RECORDED_AUTHORS};
// The Atlas layout reads and the operator build (migration 197).
pub use repos::AtlasLayoutRepository;
pub use repos::AtlasMapRepository;
// Abbreviated claim-id resolution (backlog 30d8b667).
pub use repos::AtlasServeRepository;
pub use repos::{id_prefix_bounds, ID_PREFIX_CONTENT_CHARS, MIN_ID_PREFIX_HEX};
pub use repos::{
    ClaimImport, EdgeImport, ExternalEdgeImport, ExternalIdMatch, ExternalIdentityRepository,
    ExternalImport, ExternalPaperImport, ExternalRef, IdPrefixKind, IdPrefixRepository,
    PaperImport, IMPORTABLE_EDGE_RELATIONSHIPS,
};
// The Atlas leaf node sets (Atlas W3).
pub use repos::AtlasLeafRepository;
// The Atlas "by meaning" hierarchy's reads (Atlas W4).
pub use repos::AtlasMeaningRepository;
// The rows behind the Atlas leaf flow weights (Atlas W7).
pub use repos::AtlasFlowRepository;
// The Atlas naming step's run reads (Atlas W8).
pub use repos::AtlasNamingRepository;
// The sources overview (`GET /api/v1/sources/overview`).
pub use repos::{
    SourceAuthor, SourceCursor, SourceDetail, SourceEntry, SourceKind, SourceOverviewRepository,
    SourcePage, SourcePeople, SourcePerson, SourceQuery, SourceScope,
    SOURCES_OVERVIEW_STATEMENT_TIMEOUT, SOURCES_PAGE_DEFAULT, SOURCES_PAGE_MAX, SOURCE_AUTHORS_MAX,
    SOURCE_PEOPLE_CLAIMS_MAX, SOURCE_PEOPLE_MAX, SOURCE_PEOPLE_STATEMENT_TIMEOUT,
};
// The ego/placement reads the Explorer's claim page and graph canvas call.
pub use repos::{
    ClaimContextRepository, ClaimIdPrefixMatch, ClaimIdPrefixRepository, ClaimPlacement,
    ClusterRunRepository, ClusterRunRow, ContextClaimRow, ContextEdgeRow, ContextEdgeTally,
    ContextPage, ContextPaperRow, EgoEdgeRow, EgoEdges, EgoEntity, EgoRepository,
    CONTEXT_EPISTEMIC_RELATIONSHIPS,
};
pub use vector_literal::pgvector_literal;
pub use visibility::{Elevation, MaintenanceLease, SystemReason, Viewer};

// Re-export sqlx types that users will need
pub use sqlx::PgPool;

// Re-export row types for users of repositories
pub use repos::activity::ActivityRow;
pub use repos::community::{CommunityMemberRow, CommunityRow, MembershipOutcome};
pub use repos::conflict_density::{
    ConflictDensityRepository, FrameConflictDensity, HighConflictClaim,
};
pub use repos::context::ContextRow;
pub use repos::divergence::DivergenceRow;
pub use repos::edge::{
    AttributedClaimRow, AuthoredWriteTelemetry, BbaCleanup, ClaimDependentRow, ClaimLinkRow,
    EdgeEnd, EdgeRefusal, EdgeRow, EdgeWithdrawal, IncidentEdges, PageLinkScope, SourcedEdgeBba,
    SymmetricEdgeUpsert, WithdrawnEdgeBbas, ALTERNATIVE_OF_PAIR_INDEX, ALTERNATIVE_OF_PAIR_REFUSAL,
    EDGE_MOVES_BELIEF_SQL, EDGE_RETRACT_DEFERRAL_REASON, EPISTEMIC_RELATIONSHIPS,
    MOVES_BELIEF_PROPERTY, PAIR_LINK_REFUSAL, PAIR_UNIQUE_RELATIONSHIPS, SHIFTED_TO_PAIR_INDEX,
    SHIFTED_TO_PAIR_REFUSAL,
};
pub use repos::factor::{BpMessageRow, FactorRow};
pub use repos::frame::{ClaimFrameRow, FrameRow};
pub use repos::graph_view::{
    AtomicNodeRow, CompoundGroupRow, CompoundNeighborRow, CompoundNodeRow, GqlColumn, GqlCondition,
    GqlDirection, GqlNodeTable, GqlOp, GqlValue, GqlWalk, GraphNodeRow, InducedEdgeRow,
    NeighborhoodEdgeRow, StructuralEdgeRow, SubgraphClaimRow, SubgraphEdgeRow, SubgraphEvidenceRow,
    SubgraphTraceRow,
};
pub use repos::mass_function::{
    cached_combination_slot_holds_input, delete_edge_bbas, BbaSlot, CachedBelief, EdgeBbaCascade,
    MassFunctionRow, CACHED_COMBINATION_UNFOLDED,
};
// `repos::ownership` is intentionally absent: 40969da5 retired the legacy
// `ownership` table on this line. The export came in from main, which still
// carries the module, and is dropped rather than resurrected.
pub use repos::perspective::PerspectiveRow;
pub use repos::scoped_belief::ScopedBeliefRow;

// Re-export the agent epistemic-profile reads
pub use repos::agent_profile::{AgentClaimProfileRow, AgentProfileRepository, EvidenceTypeCount};

// Re-export Lineage types for users of LineageRepository
pub use repos::lineage::{
    AncestorIds, LcaResult, LineageClaim, LineageEvidence, LineageNode, LineageResult,
    LineageTrace, ANCESTOR_DERIVATION_RELATIONSHIPS, ANCESTOR_ID_RELATIONSHIPS, LINEAGE_INCOMING,
};

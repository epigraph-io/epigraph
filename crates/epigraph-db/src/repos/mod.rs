//! Repository layer for database operations
//!
//! This module provides repository implementations for each domain entity,
//! following the repository pattern to abstract database access.

pub mod activity;
pub mod admin_act;
pub mod admin_act_ceremony;
pub mod admin_cascade;
pub mod admin_scope_enforcement;
pub mod agent;
pub mod agent_disclosure;
pub mod agent_identity;
pub mod agent_key;
pub mod agent_lookup;
pub mod agent_profile;
pub mod alternative_set;
pub mod analysis;
pub mod assertion_nonce;
pub mod atlas_flow;
pub mod atlas_layout;
pub mod atlas_leaf;
pub mod atlas_map;
pub mod atlas_meaning;
pub mod atlas_naming;
pub mod atlas_serve;
pub mod atom_axiom;
pub mod atomicity_screen;
pub mod authored_by;
pub mod authorization_code;
pub mod authorize_session;
pub mod behavioral_execution;
pub mod belief_recompute_queue;
pub mod bug_report;
pub mod candidate_state;
pub mod challenge;
pub mod claim;
pub mod claim_context;
pub mod claim_embedding;
pub mod claim_encryption;
pub mod claim_history;
pub mod claim_id_prefix;
pub mod claim_ingest;
pub mod claim_retraction;
pub mod claim_role;
pub mod claim_shift;
pub mod claim_signature_revocation;
pub mod claim_theme;
pub mod claim_version;
pub mod claim_visibility;
pub mod claim_withdrawal;
pub mod cluster_neighborhood;
pub mod cluster_run;
pub mod community;
pub mod compound_valuation;
pub mod conflict_density;
pub mod context;
pub mod corpus_stats;
pub mod counterfactual;
pub mod countersign;
pub mod declared_edge;
pub mod decomposition_priority;
pub mod derivation_scope;
pub mod divergence;
pub mod edge;
pub mod edge_encryption;
pub mod edge_signature;
pub mod ego;
pub mod elevated_access;
pub mod elevation_ceremony;
pub mod embedding_space;
pub mod entity;
pub mod entity_type;
pub mod event;
pub mod evidence;
pub mod evidence_encryption;
pub mod experiment;
pub mod external_identity;
pub mod factor;
pub mod foreign_attach;
pub mod frame;
pub mod graph_view;
pub mod group;
pub mod group_key_epoch;
pub mod group_membership;
pub mod hypothesis;
pub mod ingest_author;
pub mod ingest_written;
pub mod instance_admin;
pub mod job;
pub mod learning_event;
pub mod lineage;
pub mod link_repeat;
pub mod maintenance_lock;
pub mod mass_function;
pub mod match_blocker;
pub mod match_candidate;
pub mod match_features;
pub mod method;
pub mod oauth_client;
pub mod paper;
pub mod passkey;
pub mod passkey_ceremony;
pub mod person_team_group;
pub mod perspective;
pub mod plan_kept_link;
pub mod policy;
pub mod privatization;
pub mod provenance;
pub mod provenance_chain;
pub mod recall_event;
pub mod refresh_token;
pub mod resolution;
pub mod revoked_access_token;
pub mod role_assignment;
pub mod rulings_docket;
pub mod run;
pub mod scoped_belief;
pub mod seal_ledger;
pub mod seal_map_rows;
pub mod security_event;
pub mod seed_posture;
pub mod semantic_link;
pub mod sheaf;
pub mod sources;
pub mod submit_idempotency;
pub mod supersede_delta;
pub mod system_agent;
pub mod trace;
pub mod triple;
pub(crate) mod vector_scan;
pub mod webhook;
pub mod workflow;
pub mod workflow_execution;
pub mod workflow_outcome_metrics;
pub mod workflow_portability;
pub mod workflow_run;
pub mod workflow_visibility;
pub mod write_record;

// Re-export all repositories for convenience
pub use activity::ActivityRepository;
pub use admin_act::{AdminActRepository, AdminActRow};
pub use admin_act_ceremony::{ActConfirmation, AdminActCeremony, CeremonyAct, ProposedAct};
pub use admin_scope_enforcement::{
    AdminScopeArmingCache, AdminScopeChange, AdminScopeEnforcement, AdminScopeState,
    AdminScopeSwitch,
};
pub use agent::{
    AgentCapabilitiesRow, AgentIdentityRow, AgentPublicProfile, AgentRepository, AuthorNaming,
    AuthorNamingFacts, AuthorOperator, CapabilityFilter, OperatorLink, OperatorLinkOutcome,
    ProfileVisibility, ProfileVisibilitySet, RetiredLinkOutcome, RoleAgentRunGate, SpeaksFor,
};
pub use agent::{
    DelegationLive, RunTokens, SignerAgentType, KEY_KIND_SEED_DERIVED, RUN_TOKENS_ENV,
};
pub use agent::{CLIENT_ALLOWLIST_BINDING, HUMAN_OPERATOR_BINDING, LIVE_LINK_BINDING};
pub use agent_disclosure::{
    disclosure_lateral_sql, redact_agent, AgentDisclosureRepository, Disclosure,
};
pub use agent_identity::{
    AgentIdentityRepository, IdentityRegistered, IdentityRegistration, PromptBlob, PromptBlobRead,
    PromptFile, PromptHistoryCursor, PromptHistoryEntry, PromptHistoryIndexEntry,
    PromptHistoryPage, PromptSnapshot, PromptSnapshotIndex, PROMPT_HISTORY_PAGE_MAX,
};
pub use agent_key::{AgentKeyRepository, AgentKeyRow, AttestedKeyRow};
pub use agent_lookup::{
    AgentCard, AgentKind, AgentLookupRepository, AgentNameMatch, AgentRef, AgentSearchHit,
    AuthorNode, CardCounts, CardRole, FindAgentQuery, FindAgentResult, MatchTier,
};
pub use agent_profile::{AgentClaimProfileRow, AgentProfileRepository, EvidenceTypeCount};
pub use alternative_set::{AlternativePairRow, AlternativeSetRepository};
pub use analysis::{AnalysisRecord, AnalysisRepository, ClaimSummary, NewAnalysis};
pub use atlas_flow::{AtlasFlowRepository, EvidenceMassRow, FlowInputs};
pub use atlas_layout::{
    AtlasLayoutRepository, DetailPart, LayoutBuild, LayoutLinkCursor, LayoutLinkOut, LayoutLinkRow,
    LayoutOverview, LayoutRegionOut, LayoutRunRow, LayoutThemeOut, LinkPage, LinkPairCursor,
    LinkPairRow, LinkSide, LinkSideKind, PlacementLayoutRow, PublicLayoutInputs,
    PublicThemeCentroid, PublicThemeLinkCount, RegionDetail, ThemePageCursor, ThemePlacement,
    UnplacedCursor, UnplacedPage, VisibleRegionRow, VisibleThemeRow, ATLAS_DEFAULT_RELATIONSHIPS,
    ATLAS_LAYOUT_ALGO, ATLAS_LAYOUT_EXTENT, ATLAS_PAGE_MAX, ATLAS_STRUCTURE_RELATIONSHIPS,
};
pub use atlas_leaf::{
    assemble_leaf, claim_attachments, fallback_split, resolve_with_fallback, AtlasLeafRepository,
    CappedClaim, LeafCounts, LeafEdge, LeafEdgeOrigin, LeafNode, LeafNodeKind, LeafNodeSet,
    LeafOutcome, LeafRows, NeedsSplit, SplitReason, StoredLeafEdge, ATLAS_LEAF_NODE_CAP,
    DERIVED_FILER_RELATIONSHIP,
};
pub use atlas_map::{
    AtlasHierarchy, AtlasMap, AtlasMapRepository, LevelDoc, MapEpochs, MapLevel, NewMapRun,
};
pub use atlas_meaning::{AtlasMeaningRepository, ThemeMembers};
pub use atlas_naming::{AtlasNamingRepository, FinishedRun, RunLevel, StoredName};
pub use atlas_serve::{AtlasServeRepository, ServedRun, ThemeRoot};
pub use atomicity_screen::{AtomicityScreenRepository, ScreenPopulation, ScreenRow};
pub use authored_by::{
    AgentAuthorship, AuthorRef, AuthoredBy, AuthoredByRepository, Corroboration, Filer, Ingester,
    LiteratureAuthorship, PaperAuthor, PaperAuthorship, PaperIngest, PaperRef, PromptSnapshotAt,
    PromptSnapshotAudience, PROMPT_SNAPSHOT_AUDIENCE,
};
pub use candidate_state::{
    CandidateDecision, CandidateKind, CandidateQueueRow, CandidateStateRepository, DecidedEdge,
    LiveTwin, RestoredLink, UncommittedRows,
};
pub use challenge::{ChallengeRepository, ChallengeRow, GapChallengeRow};
pub use claim::{
    carries_dedup_identity_key, claim_is_sealed_conn, claim_sealed_code, either_sealed_conn,
    is_telemetry_shaped, refuse_challenge_of_unopened_conn, reserved_edge_property_refusal,
    withhold_link_words_conn, withhold_patched_link_words_conn, workflow_source_edge_refusal,
    AdminClaimAction, AdminClaimWrite, AdminToken, BackfillText, BeliefBoundedClaimHit, BeliefSort,
    BetaTrackInput, ClaimBeliefColumns, ClaimDispute, ClaimEmbeddingHit, ClaimListFilter,
    ClaimNeighbor, ClaimPairDistance, ClaimRepository, ClaimSortField, ClaimSortOrder,
    ConsolidateEdgeMigration, ConsolidateMode, ConsolidateResult, CreatedWindow, DedupRepair,
    DedupReversal, DedupRevert, DuplicateProvenance, EdgeTenancy, EmbeddingPage,
    EmbeddingSeedScope, EvolveStepResult, FlatPage, FlatRanking, FrameClaimBeliefHit,
    GraphExpansionHit, GroundedNeighbor, HeldClaim, HybridCandidates, HybridHit, HybridPage,
    LabelQuery, LevelAndSourceType, LineageHead, MarkedDuplicate, MarkedDuplicateRow,
    MarkedDuplicates, MovedBba, NearestClaimHit, PatchClaimDiff, PatchClaimInput,
    PromotionStanding, SemanticFlatPage, SemanticSelectedClaim, SortDirection, SupersedeActor,
    SupersedeCause, SupersedeEdgeMigration, SupersedeTool, SweepCandidate, UnmarkedDuplicate,
    CLAIM_SEALED, CONSOLIDATE_MAX_SOURCES, CONSOLIDATE_MIN_SOURCES, DEDUP_IDENTITY_KEY_RESERVED,
    DEDUP_IDENTITY_SETTING, DUPLICATE_IDENTITY_PROPERTY, DUPLICATE_IDENTITY_RELATIONSHIP,
    EXPANSION_RELATIONSHIPS, NOT_EMBED_OPTED_OUT_PLAN_CLAIM, PROPERTIES_WITHHELD_KEY,
    PROPERTIES_WITHHELD_NOTICE, REASON_WITHHELD_KEY, REASON_WITHHELD_NOTICE,
    RESERVED_EDGE_PROPERTIES, SEALED_LINK_PROPERTIES, SUPERSEDE_ACT_KEY_RESERVED,
    SUPERSEDE_ACT_PROPERTY, SUPERSEDE_ACT_SETTING, SUPERSEDE_ACT_TOOLS, TEXT_LOCK_HOLDER,
};
pub use claim_context::{
    ClaimContextRepository, ContextClaimRow, ContextEdgeRow, ContextEdgeTally, ContextPage,
    ContextPaperRow, CONTEXT_EPISTEMIC_RELATIONSHIPS,
};
pub use claim_history::{
    PredecessorHit, RetiredLexicalHit, RetiredLexicalScope, MAX_HISTORY_ROWS, MAX_PREDECESSOR_DEPTH,
};
pub use claim_id_prefix::{
    id_prefix_bounds, ClaimIdPrefixMatch, ClaimIdPrefixRepository, IdPrefixKind,
    IdPrefixRepository, ID_PREFIX_CONTENT_CHARS, MIN_ID_PREFIX_HEX,
};
pub use claim_ingest::{
    credited_agent_end, ingest_only_edge_refusal, is_agent_attribution, ClaimIngestRecord,
    ClaimIngestRepository, ClaimIngests, CreditedEnd, AGENT_ATTRIBUTION_REFUSAL,
    AGENT_SOURCE_AUTHORSHIP, AGENT_TARGET_AUTHORSHIP, CREATED_CLAIM_PROPERTY, INGESTED_BY_PROPERTY,
    INGEST_ONLY_REFUSAL, INGEST_RECORD_KEYS_RESERVED, INGEST_RECORD_RELATIONSHIP,
    OPERATED_BY_REFUSAL, OPERATED_BY_RELATIONSHIP,
};
pub use claim_ingest::{INGEST_AUTHORS_PROPERTY, INGEST_RECORD_SETTING, MAX_RECORDED_AUTHORS};
pub use claim_retraction::{
    Retraction, RETIRED_KIND_RETRACTION, RETRACTED_BY_RELATIONSHIP, RETRACTION_PROPERTY,
};
pub use claim_shift::ShiftedPair;
pub use claim_signature_revocation::{
    ClaimSignatureRevocationRepository, PriorRevocation, RevokeSignature, SignatureRevocation,
};
pub use claim_theme::{
    centroid_columns_for_dim, BoundaryClaimRow, ClaimThemeRepository, ClaimThemeRow,
    DistantClaimsRow, NeighbourhoodThemeCoverage, RecomputedThemeRow, SealEmptiedThemes,
    SplitCandidateRow, ThemeMemberRow, ThemeOverviewCursor, ThemeOverviewPage, ThemeOverviewRow,
    ThemeSummaryRow, UnthemedAssignmentPreviewRow, THEME_OVERVIEW_PAGE_MAX,
};
pub use claim_version::{ClaimVersionRepository, ClaimVersionRow};
pub use claim_visibility::{
    preview_refusal, AuthorOutcome, ChoiceResolution, DefaultGroupSetting, DocumentOutcome,
    NarrowOutcome, NarrowRun, NarrowTo, PrivateReason, ResolvedWriteDecl, TeamWriteGrant,
    VisibilityActOutcome, WriteTenancyReport,
};
pub use claim_withdrawal::{
    ClaimWithdrawalRepository, NewClaimWithdrawal, ReviveOutcome, WITHDRAWAL_KIND,
};
pub use cluster_neighborhood::{ClusterNeighborhoodRepository, NewNeighborhood};
pub use cluster_run::{
    BridgeEdgeRow, ClaimPlacement, ClusterRunRepository, ClusterRunRow, LouvainClaimNode,
    NewGraphCluster, ALGO_LOUVAIN_BRIDGE,
};
pub use community::{CommunityRepository, MembershipOutcome};
pub use conflict_density::{ConflictDensityRepository, FrameConflictDensity, HighConflictClaim};
pub use context::ContextRepository;
pub use corpus_stats::{CorpusCounts, CorpusStatsRepository};
pub use counterfactual::{CounterfactualRepository, CounterfactualRow};
pub use countersign::{CountersignDecision, CountersignRepository, CountersignedRow};
pub use divergence::DivergenceRepository;
pub use edge::{EdgeRepository, IncidentEdgeTenancy};
pub use ego::{EgoEdgeRow, EgoEdges, EgoEntity, EgoRepository};
pub use elevated_access::ElevatedAccess;
pub use elevation_ceremony::{
    record_standing_refusal, AssertedCredential, CeremonyTicket, Confirmation, ElevationCeremony,
    EndReason, LiveElevation, Redemption, StandingCeremony, TicketMode, TicketPasskey,
};
pub use embedding_space::{
    EmbeddingSpaceAudit, EmbeddingSpaceRepository, EmbeddingSpaceRow, StoredSpace,
    DEFAULT_EMBEDDING_SPACE, OFFLINE_EMBEDDING_SPACE,
};
pub use entity::{EntityRepository, EntityRow};
pub use entity_type::{EntityTypeEntry, EntityTypeRepository, TenancyPrecondition};
pub use event::{
    EventAfter, EventCursor, EventLogCursor, EventPage, EventQuery, EventRepository, EventRow,
};
pub use evidence::{evidence_embedding_text, EMBEDDED_EVIDENCE_TYPE};
pub use evidence::{
    DatasetEvidence, DerivationEvidence, EmbeddingSpace, EvidenceAtTimeRow, EvidenceClaimLink,
    EvidenceDetailRow, EvidenceDirection, EvidenceEdge, EvidenceEdgeRow, EvidenceListFilter,
    EvidenceListRow, EvidenceRepository, EvidenceSearchResult, EvidenceTenancy, EvidenceToEmbed,
    FigureClaimSearchResult,
};
pub use experiment::{
    ExperimentRepository, ExperimentResultRepository, ExperimentResultRow, ExperimentRow,
    PublishedExperiment,
};
pub use external_identity::{
    ClaimImport, EdgeImport, ExternalEdgeImport, ExternalIdMatch, ExternalIdentityRepository,
    ExternalImport, ExternalPaperImport, ExternalRef, PaperImport, IMPORTABLE_EDGE_RELATIONSHIPS,
    MAX_EXTERNAL_ID_CHARS, MAX_EXTERNAL_VERSION_CHARS,
};
pub use factor::FactorRepository;
pub use frame::FrameRepository;
pub use graph_view::{
    AtomicNodeRow, CompoundGroupRow, CompoundNeighborRow, CompoundNodeRow, GqlColumn, GqlCondition,
    GqlDirection, GqlNodeTable, GqlOp, GqlValue, GqlWalk, GraphNodeRow, GraphViewRepository,
    InducedEdgeRow, NeighborhoodEdgeRow, StructuralEdgeRow, SubgraphClaimRow, SubgraphEdgeRow,
    SubgraphEvidenceRow, SubgraphTraceRow,
};
pub use hypothesis::HypothesisRepository;
pub use ingest_author::{AuthorNameCorrection, IngestAuthorRepository, MayCredit};
pub use ingest_written::{
    create_ingest_author_edge_if_absent_conn, create_ingest_written_edge_if_absent_conn,
    ingest_written_by_sql, ingest_written_edge_sql, record_author_replacement_signed_conn,
    same_ingest_sql, without_ingest_marker, AuthorRecord, AUTHOR_NAME_FIELD, AUTHOR_ORCID_FIELD,
    AUTHOR_REPLACEMENT_RELATIONSHIP, INGEST_AUTHORSHIP_SETTING, INGEST_WRITTEN_BY_FIELD,
    INGEST_WRITTEN_KEY_RESERVED, INGEST_WRITTEN_PROPERTY, INGEST_WRITTEN_SETTING,
    INGEST_WRITTEN_SHAPES,
};
pub use learning_event::{LearningEventRepository, LearningEventRow};
pub use lineage::LineageRepository;
pub use mass_function::MassFunctionRepository;
pub use match_candidate::{
    DecideOutcome, MatchCandidateRepo, MatchCandidateRow, RetiredEdge, RetirementOutcome,
};
pub use method::{
    MethodCapability, MethodEvidenceStrength, MethodFailureModes, MethodForCapability,
    MethodRecord, MethodRepository, MethodSearchResult, MethodSourcePaper, MethodUsageExample,
};
pub use paper::{
    AssertedClaimRow, IngestAssertedClaimRow, PaperAuthorEdge, PaperAuthorListing,
    PaperIngestPrincipal, PaperRepository, PaperRow, SourceDigestSet, AUTHORED_EXPLICIT_KEY,
    AUTHORED_INGESTED_BY_KEY, AUTHORED_NAME_KEY, AUTHORED_PENDING_KEY, AUTHORED_REPLACES_KEY,
    AUTHORED_REPLACES_KEY_RESERVED,
};
pub use perspective::PerspectiveRepository;
pub use policy::PolicyRepository;
pub use provenance_chain::{
    ProvenanceChain, ProvenanceChainRepository, ProvenanceEdge, ProvenanceNode, MAX_CHAIN_NODES,
    PROVENANCE_INCOMING, PROVENANCE_OUTGOING,
};
pub use recall_event::{
    NewRecallEvent, OwnRecallFilter, RecallEventRepository, RecallEventRow, DEFAULT_RETENTION_DAYS,
    PRUNABLE_EVENT_TYPES,
};
pub use resolution::{ResolutionPlan, ResolutionRepository, ResolutionSubject, ResolutionView};
pub use run::{
    ChainFault, CreatedRun, NewRun, RevisedRun, RunChain, RunFields, RunRecording, RunRepository,
    RunRevision, RunRow, RUN_KINDS,
};
pub use scoped_belief::ScopedBeliefRepository;
pub use semantic_link::SemanticLinkRepository;
pub use sheaf::{ClaimNeighborBetpRow, EpistemicEdgePairRow, SheafRepository};
pub use sources::{
    SourceAuthor, SourceCursor, SourceDetail, SourceEntry, SourceKind, SourceOverviewRepository,
    SourcePage, SourcePeople, SourcePerson, SourceQuery, SourceScope,
    SOURCES_OVERVIEW_STATEMENT_TIMEOUT, SOURCES_PAGE_DEFAULT, SOURCES_PAGE_MAX, SOURCE_AUTHORS_MAX,
    SOURCE_PEOPLE_CLAIMS_MAX, SOURCE_PEOPLE_MAX, SOURCE_PEOPLE_STATEMENT_TIMEOUT,
};
pub use submit_idempotency::SubmitIdempotencyRepository;
pub use trace::{ReasoningTraceRepository, TraceProvenanceStep};
pub use triple::{IndexCounts, MentionRow, TripleRepository, TripleRow};
pub use webhook::{WebhookSubscriptionRepository, WebhookSubscriptionRow};
pub use workflow::{
    hierarchical_outcome_variance, validate_outcome_idempotency_key, validate_outcome_metrics,
    ExecutedClaim, FlatWorkflowClaim, FrozenPlanEdgeRow, FrozenPlanRead, FrozenPlanRow,
    GoalMatchCandidate, HierarchicalOutcomeCounters, HierarchicalOutcomeRecord,
    HierarchicalOutcomeResult, HierarchicalWorkflowRow, NewHierarchicalOutcomeReport,
    PlanStructureEdgeRow, ReporterStanding, ResolvedStep, ScoredHierarchicalWorkflowRow,
    WorkflowGoalEmbeddingHit, WorkflowListRow, WorkflowRecallResult, WorkflowReferenceRow,
    WorkflowRepository,
};

// Privacy / encryption repositories
pub use assertion_nonce::{AssertionNonceRepository, NonceConsumption};
pub use behavioral_execution::{
    BehavioralExecutionRepository, BehavioralExecutionRow, DeviationReasonSummary,
    RecentExecutionRow,
};
pub use claim_embedding::{ClaimVectorRepository, MissingClaim, RegisteredSpace};
pub use claim_encryption::{ClaimEncryptionRepository, ClaimEncryptionRow};
pub use edge_encryption::{EdgeEncryptionRepository, EdgeEncryptionRow};
pub use edge_signature::{
    edge_attestation_canonical_json, edge_attestation_digest, EdgeAttestation, EdgeSignOutcome,
    EdgeSignatureCheck, EdgeSignatureRepository, EdgeSigningCoverage, EdgeSigningKey,
    PlanMemberAdminAct,
};
pub use evidence_encryption::{EvidenceEncryptionRepository, EvidenceEncryptionRow};
pub use group::{GroupRepository, GroupRow};
pub use group_key_epoch::{GroupKeyEpochRepository, KeyEpochRow, RotateOutcome};
pub use group_membership::{
    AddMemberOutcome, Control, ControlVerb, GroupMembershipRepository, MembershipRow,
    RevokeOutcome, TeamAuthority, TeamAuthorityOutcome,
};
pub use instance_admin::{InstanceAdminRepository, InstanceAdminRow};
pub use job::{JobRepository, JobRow, JobTxError, ReapedRow, StrandedPlanRow};
pub use match_blocker::MatchBlockerRepository;
pub use match_features::{MatchFeatureRepository, PairFeatureRow};
pub use oauth_client::{OAuthClientRepository, OAuthClientRow};
pub use passkey::{CompromisedRevoke, PasskeyEnrollmentRow, PasskeyRepository, PasskeyRow};
pub use passkey_ceremony::{
    CeremonyEnrollment, EnrollmentAnchor, PasskeyCeremony, PendingEnrollment, VerifiedPasskey,
};
pub use provenance::{ProvenanceLogRow, ProvenanceRepository, AUTO_POLICY_AUTHORIZER_ID};
pub use refresh_token::{
    RefreshCheck, RefreshRevokeReason, RefreshRotateOutcome, RefreshTokenRepository,
    RefreshTokenRow,
};
pub use revoked_access_token::RevokedAccessTokenRepository;
pub use role_assignment::{RoleAssignmentRepository, RoleAssignmentRow};
pub use security_event::{SecurityEventFilter, SecurityEventRepository, SecurityEventRow};
pub use supersede_delta::{EdgeKeyedBba, FactorlessEdge, SupersedeDeltaRepository};
pub use system_agent::{SystemAgentLookup, SystemAgentRepository, SystemAgentRole};
pub use workflow_execution::{WorkflowExecutionRepository, WorkflowExecutionRow};
pub use workflow_portability::{PortabilityFilter, PortabilityMarker, StoredPortability};
pub use workflow_run::{WorkflowRunRepository, WorkflowRunRow};
pub use workflow_visibility::{
    unreadable_parts_left_out, workflow_refusal, workflow_undo_needs_own_sign_in, ReportByAnother,
    WorkflowPlanToShare, WorkflowRowOutcome,
};

/// Compare what a write could SEE with what it CHANGED, and refuse loudly when
/// row security left a row it had to change as it was.
///
/// Migrations 115 and 117 made DELETE (every tier-A table) and UPDATE (`edges`
/// and the four registries) owner-scoped with RESTRICTIVE USING clauses. A
/// USING clause that refuses a row does not raise: the statement matches zero
/// rows and reports success. A caller that must change the rows it names runs
/// one statement shaped
///
/// ```sql
/// WITH seen AS (SELECT 1 FROM t WHERE <pred>),
///      done AS (DELETE FROM t WHERE <pred> RETURNING 1)
/// SELECT (SELECT count(*) FROM seen), (SELECT count(*) FROM done)
/// ```
///
/// (`seen` reads under the statement's snapshot, before the write) and hands
/// the pair here. Returns the number changed.
pub(crate) fn require_all_changed(
    entity: &str,
    id: uuid::Uuid,
    action: &str,
    (seen, done): (i64, i64),
) -> Result<u64, crate::errors::DbError> {
    if done < seen {
        return Err(crate::errors::DbError::WriteRefused {
            entity: entity.to_string(),
            id,
            action: action.to_string(),
        });
    }
    Ok(u64::try_from(done).unwrap_or(0))
}

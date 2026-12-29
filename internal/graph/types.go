// Package graph implements Atreyu's Dual-Graph Memory Model:
//   1. Global Asset Graph (workspaces -> assets) shared across operations.
//   2. Per-Operation Exploration DAG (goal, intent, fact, finding, hint + causal edges).
//   3. Anchors bridging Exploration Nodes to Assets for real-time Coverage Maps.
package graph

import (
	"context"
	"encoding/json"
	"time"
)

type WorkspaceSummary struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	ScopeRuleCount int    `json:"scope_rule_count"`
}

type OperationRecord struct {
	ID               string    `json:"id"`
	WorkspaceID      string    `json:"workspace_id"`
	Name             string    `json:"name"`
	GoalPrompt       string    `json:"goal_prompt"`
	Status           string    `json:"status"`
	NoiseProfile     string    `json:"noise_profile"`
	MaxWorkers       int       `json:"max_workers"`
	BudgetTokensMax  int       `json:"budget_tokens_max"`
	BudgetTokensUsed int       `json:"budget_tokens_used"`
	BudgetTurnsMax   int       `json:"budget_turns_max"`
	BudgetTurnsUsed  int       `json:"budget_turns_used"`
	CreatedAt        time.Time `json:"created_at"`
}

type AssetInput struct {
	ParentAssetID  string         `json:"parent_asset_id,omitempty"`
	AssetType      string         `json:"asset_type"`
	CanonicalValue string         `json:"canonical_value"`
	Host           string         `json:"host,omitempty"`
	Port           *int           `json:"port,omitempty"`
	Fingerprint    map[string]any `json:"fingerprint,omitempty"`
}

type AssetRecord struct {
	ID               string          `json:"id"`
	WorkspaceID      string          `json:"workspace_id"`
	ParentAssetID    string          `json:"parent_asset_id,omitempty"`
	AssetType        string          `json:"asset_type"`
	CanonicalValue   string          `json:"canonical_value"`
	Host             string          `json:"host"`
	Port             *int            `json:"port,omitempty"`
	FingerprintJSON  json.RawMessage `json:"fingerprint_json"`
	EnrichmentStatus string          `json:"enrichment_status"`
	DiscoveredAt     time.Time       `json:"discovered_at"`
}

type NodeInput struct {
	OperationID       string         `json:"operation_id"`
	NodeType          string         `json:"node_type"`
	Status            string         `json:"status,omitempty"`
	Title             string         `json:"title"`
	Body              string         `json:"body,omitempty"`
	PrerequisiteFacts []string       `json:"prerequisite_facts,omitempty"`
	Metadata          map[string]any `json:"metadata,omitempty"`
	ParentNodeID      string         `json:"parent_node_id,omitempty"`
	EdgeType          string         `json:"edge_type,omitempty"`
	AnchorAssetIDs    []string       `json:"anchor_asset_ids,omitempty"`
}

type ExplorationNode struct {
	ID                string          `json:"id"`
	OperationID       string          `json:"operation_id"`
	NodeType          string          `json:"node_type"`
	Status            string          `json:"status"`
	Title             string          `json:"title"`
	Body              string          `json:"body"`
	PrerequisiteFacts []string        `json:"prerequisite_facts"`
	MetadataJSON      json.RawMessage `json:"metadata_json"`
	ClaimedByWorkerID string          `json:"claimed_by_worker_id,omitempty"`
	CreatedAt         time.Time       `json:"created_at"`
}

type ExplorationEdge struct {
	ID          string `json:"id"`
	OperationID string `json:"operation_id"`
	FromNodeID  string `json:"from_node_id"`
	ToNodeID    string `json:"to_node_id"`
	EdgeType    string `json:"edge_type"`
}

type NodeDetail struct {
	Node           ExplorationNode   `json:"node"`
	OutboundEdges  []ExplorationEdge `json:"outbound_edges"`
	InboundEdges   []ExplorationEdge `json:"inbound_edges"`
	AnchoredAssets []AssetRecord     `json:"anchored_assets"`
}

type GraphOverview struct {
	OperationID         string           `json:"operation_id"`
	NodeCountsByType    map[string]int   `json:"node_counts_by_type"`
	GoalCountsByStatus  map[string]int   `json:"goal_counts_by_status"`
	IntentCountsByState map[string]int   `json:"intent_counts_by_state"`
	TotalWorkspaceAsset int              `json:"total_workspace_assets"`
	UntestedAssetCount  int              `json:"untested_asset_count"`
	CoveragePercent     float64          `json:"coverage_percent"`
	OpenGoals           []ExplorationNode `json:"open_goals"`
	OpenIntents         []ExplorationNode `json:"open_intents"`
}

type PlannerTodolist struct {
	OperationID string          `json:"operation_id"`
	RoundNumber int             `json:"round_number"`
	ItemsJSON   json.RawMessage `json:"items_json"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

type ClaimedIntent struct {
	WorkerRunID    string            `json:"worker_run_id"`
	Intent         ExplorationNode   `json:"intent"`
	AnchoredAssets []AssetRecord     `json:"anchored_assets"`
}

type WorkerRunRecord struct {
	ID               string     `json:"id"`
	OperationID      string     `json:"operation_id"`
	IntentNodeID     string     `json:"intent_node_id"`
	Status           string     `json:"status"`
	BudgetTokensUsed int        `json:"budget_tokens_used"`
	TurnsUsed        int        `json:"turns_used"`
	Summary          string     `json:"summary"`
	StartedAt        time.Time  `json:"started_at"`
	FinishedAt       *time.Time `json:"finished_at,omitempty"`
}

type WorkerTraceRecord struct {
	ID          string          `json:"id"`
	WorkerRunID string          `json:"worker_run_id"`
	OperationID string          `json:"operation_id"`
	StepSeq     int             `json:"step_seq"`
	ToolName    string          `json:"tool_name"`
	ArgsJSON    json.RawMessage `json:"args_json"`
	OutputText  string          `json:"output_text"`
	ExitCode    *int            `json:"exit_code,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
}

type FindingInput struct {
	WorkspaceID     string `json:"workspace_id"`
	OperationID     string `json:"operation_id"`
	CaseID          string `json:"case_id,omitempty"`
	AssetID         string `json:"asset_id,omitempty"`
	TrafficRecordID string `json:"traffic_record_id,omitempty"`
	ParentNodeID    string `json:"parent_node_id,omitempty"`
	Title           string `json:"title"`
	Severity        string `json:"severity"`
	ProofMarkdown   string `json:"proof_markdown"`
}

type FindingRecord struct {
	ID                string    `json:"id"`
	CaseID            string    `json:"case_id,omitempty"`
	OperationID       string    `json:"operation_id"`
	ExplorationNodeID string    `json:"exploration_node_id,omitempty"`
	AssetID           string    `json:"asset_id,omitempty"`
	TrafficRecordID   string    `json:"traffic_record_id,omitempty"`
	Title             string    `json:"title"`
	Severity          string    `json:"severity"`
	ProofMarkdown     string    `json:"proof_markdown"`
	RetestStatus      string    `json:"retest_status"`
	CreatedAt         time.Time `json:"created_at"`
}

type FindingCaseInput struct {
	CaseID        string  `json:"case_id,omitempty"`
	WorkspaceID   string  `json:"workspace_id"`
	Title         string  `json:"title"`
	CWEID         string  `json:"cwe_id"`
	Severity      string  `json:"severity"`
	CVSSScore     float64 `json:"cvss_score"`
	CVSSVector    string  `json:"cvss_vector"`
	Status        string  `json:"status"`
	RemediationMD string  `json:"remediation_md"`
}

type FindingCaseRecord struct {
	ID            string    `json:"id"`
	WorkspaceID   string    `json:"workspace_id"`
	Title         string    `json:"title"`
	CWEID         string    `json:"cwe_id"`
	Severity      string    `json:"severity"`
	CVSSScore     float64   `json:"cvss_score"`
	CVSSVector    string    `json:"cvss_vector"`
	Status        string    `json:"status"`
	RemediationMD string    `json:"remediation_md"`
	CreatedAt     time.Time `json:"created_at"`
}

type FindingCaseDetail struct {
	Case     FindingCaseRecord `json:"case"`
	Findings []FindingRecord   `json:"findings"`
}

// Repository abstracts Dual-Graph persistence across PostgreSQL 16 and race-test mocks.
type Repository interface {
	ListWorkspaces(ctx context.Context) ([]WorkspaceSummary, error)
	CreateOperation(ctx context.Context, workspaceID, name, goalPrompt, noiseProfile string, maxWorkers, maxTokens, maxTurns int, createdBy *string) (OperationRecord, error)
	GetOperation(ctx context.Context, opID string) (OperationRecord, error)
	ListOperations(ctx context.Context, workspaceID string) ([]OperationRecord, error)
	UpdateOperationStatus(ctx context.Context, opID, status string) error

	UpsertAssets(ctx context.Context, workspaceID string, assets []AssetInput) ([]AssetRecord, error)
	ListAssets(ctx context.Context, workspaceID, assetType, hostFilter string) ([]AssetRecord, error)
	ListUntestedAssets(ctx context.Context, workspaceID, operationID string) ([]AssetRecord, error)
	RecordAssetIntelligence(ctx context.Context, assetID string, intel map[string]any) error

	CreateNode(ctx context.Context, in NodeInput) (ExplorationNode, error)
	UpdateNodeStatus(ctx context.Context, nodeID, status, bodyAppend string) error
	CreateEdge(ctx context.Context, opID, fromID, toID, edgeType string) error
	AnchorNodeToAssets(ctx context.Context, opID, nodeID string, assetIDs []string) error
	GetGraphOverview(ctx context.Context, opID string) (GraphOverview, error)
	GetNodeDetail(ctx context.Context, opID, nodeID string) (NodeDetail, error)
	ListNodesByType(ctx context.Context, opID, nodeType string) ([]ExplorationNode, error)
	ProveGoal(ctx context.Context, opID, goalNodeID string, evidenceNodeIDs []string, summary string) error
	GetTodolist(ctx context.Context, opID string) (PlannerTodolist, error)
	SaveTodolist(ctx context.Context, opID string, round int, items json.RawMessage) error

	ClaimNextIntent(ctx context.Context, opID string, intentTokenBudget int) (*ClaimedIntent, error)
	FinishWorkerRun(ctx context.Context, workerRunID, intentNodeID, runStatus, intentStatus, summary string) error
	AppendWorkerTrace(ctx context.Context, workerRunID, opID string, stepSeq int, toolName string, args json.RawMessage, output string, exitCode *int) (string, error)
	SearchWorkerTraces(ctx context.Context, opID, query string, limit int) ([]WorkerTraceRecord, error)
	ListWorkerRuns(ctx context.Context, opID string) ([]WorkerRunRecord, error)
	GetWorkerTraces(ctx context.Context, workerRunID string) ([]WorkerTraceRecord, error)
	GetWorkerTraceOutput(ctx context.Context, traceID string) (WorkerTraceRecord, error)

	ReportFinding(ctx context.Context, in FindingInput) (FindingRecord, error)
	UpdateFinding(ctx context.Context, findingID, severity, proofMD, retestStatus string) error
	UpsertFindingCase(ctx context.Context, in FindingCaseInput) (FindingCaseRecord, error)
	SearchFindingDuplicates(ctx context.Context, workspaceID, query string) ([]FindingRecord, error)
	ListFindings(ctx context.Context, workspaceID, operationID string) ([]FindingRecord, error)
	GetFinding(ctx context.Context, findingID string) (FindingRecord, error)
	GetFindingCase(ctx context.Context, caseID string) (FindingCaseDetail, error)
	GetFindingTraffic(ctx context.Context, findingID string) (map[string]any, error)
}

// PrerequisitesSatisfied checks whether every prerequisite fact ID or title substring
// required by an intent has already been recorded in existingFacts.
func PrerequisitesSatisfied(prereqs []string, existingFacts []ExplorationNode) bool {
	if len(prereqs) == 0 {
		return true
	}
	for _, req := range prereqs {
		matched := false
		for _, f := range existingFacts {
			if f.ID == req || containsFold(f.Title, req) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func containsFold(haystack, needle string) bool {
	if needle == "" {
		return true
	}
	h := []rune(haystack)
	n := []rune(needle)
	if len(n) > len(h) {
		return false
	}
	for i := 0; i <= len(h)-len(n); i++ {
		ok := true
		for j := range n {
			r1, r2 := h[i+j], n[j]
			if r1 >= 'A' && r1 <= 'Z' {
				r1 += 'a' - 'A'
			}
			if r2 >= 'A' && r2 <= 'Z' {
				r2 += 'a' - 'A'
			}
			if r1 != r2 {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

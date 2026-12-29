package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"atreyu/internal/graph"
	"atreyu/internal/llm"
)

// AgentRole enumerates strict capability boundaries across the Atreyu swarm.
const (
	RoleGoals      = "goals"
	RolePlanner    = "planner"
	RoleWorker     = "worker"
	RoleMain       = "mainagent"
	RoleMainBTW    = "mainagent_btw" // Read-only /btw side-question mode
	RoleRetester   = "retester"
	RoleJudge      = "judge" // Stage-2 Judge: ZERO callable tools (anti-hijack)
)

// CallContext carries verified operation/workspace ownership into every tool execution.
type CallContext struct {
	WorkspaceID string
	OperationID string
	WorkerRunID string
	AgentRole   string
	OnGraphMut  func(operationID string)
}

type ToolHandler func(ctx context.Context, cctx CallContext, rawArgs json.RawMessage) (any, bool, error)

type registeredTool struct {
	def          llm.ToolDef
	allowedRoles map[string]bool
	handler      ToolHandler
}

// Registry enforces JSON-Schema tool definitions and strict per-role capability locks.
type Registry struct {
	repo  graph.Repository
	tools map[string]registeredTool
}

// NewRegistry constructs and registers all 32 Dual-Graph, Coverage, Case & Trace tools.
func NewRegistry(repo graph.Repository) *Registry {
	r := &Registry{
		repo:  repo,
		tools: make(map[string]registeredTool, 32),
	}
	r.registerAll32()
	return r
}

// DefinitionsForRole returns the deterministic sorted list of tools permitted for role.
// Stage-2 Security Judge receives ZERO tools to guarantee total prompt-injection isolation.
func (r *Registry) DefinitionsForRole(role string) []llm.ToolDef {
	if role == RoleJudge {
		return nil
	}
	var names []string
	for name, t := range r.tools {
		if t.allowedRoles[role] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	out := make([]llm.ToolDef, 0, len(names))
	for _, name := range names {
		out = append(out, r.tools[name].def)
	}
	return out
}

// CatalogSummary returns all 32 registered tools and their allowed roles for UI/API inspection.
func (r *Registry) CatalogSummary() []map[string]any {
	var names []string
	for name := range r.tools {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]map[string]any, 0, len(names))
	for _, name := range names {
		t := r.tools[name]
		var roles []string
		for rl := range t.allowedRoles {
			roles = append(roles, rl)
		}
		sort.Strings(roles)
		out = append(out, map[string]any{
			"name":          t.def.Name,
			"description":   t.def.Description,
			"allowed_roles": roles,
		})
	}
	return out
}

// Execute validates role authorization, runs the tool, triggers debounced Planner wake-ups
// on graph mutations, and returns serialized JSON tool output.
func (r *Registry) Execute(ctx context.Context, cctx CallContext, name string, rawArgs json.RawMessage) (string, error) {
	t, ok := r.tools[name]
	if !ok {
		return "", fmt.Errorf("unknown tool %q", name)
	}
	if !t.allowedRoles[cctx.AgentRole] {
		return "", fmt.Errorf("RBAC capability violation: role %q is forbidden from calling %q", cctx.AgentRole, name)
	}
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage(`{}`)
	}

	result, mutated, err := t.handler(ctx, cctx, rawArgs)
	if err != nil {
		return "", err
	}
	if mutated && cctx.OnGraphMut != nil && cctx.OperationID != "" {
		cctx.OnGraphMut(cctx.OperationID)
	}

	if s, ok := result.(string); ok {
		return s, nil
	}
	b, err := json.Marshal(result)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (r *Registry) add(name, desc, schema string, roles []string, h ToolHandler) {
	roleMap := make(map[string]bool, len(roles))
	for _, rl := range roles {
		roleMap[rl] = true
	}
	r.tools[name] = registeredTool{
		def: llm.ToolDef{
			Name:        name,
			Description: desc,
			InputSchema: json.RawMessage(schema),
		},
		allowedRoles: roleMap,
		handler:      h,
	}
}

func (r *Registry) registerAll32() {
	allRead := []string{RoleGoals, RolePlanner, RoleWorker, RoleMain, RoleMainBTW, RoleRetester}

	// =========================================================================
	// DOMAIN 1: STRATEGY, TODOLIST & GRAPH NAVIGATION (7 TOOLS)
	// =========================================================================

	// 1. graph_overview
	r.add("graph_overview", "Summarize Exploration DAG counts, open goals/intents, and untested asset coverage.",
		`{"type":"object","properties":{}}`, allRead,
		func(ctx context.Context, c CallContext, _ json.RawMessage) (any, bool, error) {
			ov, err := r.repo.GetGraphOverview(ctx, c.OperationID)
			return ov, false, err
		})

	// 2. node_detail
	r.add("node_detail", "Inspect full body, causal edges, and anchored assets for an exploration node.",
		`{"type":"object","required":["node_id"],"properties":{"node_id":{"type":"string"}}}`, allRead,
		func(ctx context.Context, c CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				NodeID string `json:"node_id"`
			}
			if err := json.Unmarshal(args, &p); err != nil || p.NodeID == "" {
				return nil, false, errors.New("node_id is required")
			}
			d, err := r.repo.GetNodeDetail(ctx, c.OperationID, p.NodeID)
			return d, false, err
		})

	// 3. list_goals
	r.add("list_goals", "List all goal nodes and their proof status in the current operation.",
		`{"type":"object","properties":{}}`, allRead,
		func(ctx context.Context, c CallContext, _ json.RawMessage) (any, bool, error) {
			// GoalsAgent may also seed initial goals if title is supplied, or list existing goals.
			list, err := r.repo.ListNodesByType(ctx, c.OperationID, "goal")
			return map[string]any{"goals": list}, false, err
		})

	// 4. add_intent (STRICT INVARIANT: Planner, Goals seed, and MainAgent ONLY — NEVER Worker!)
	r.add("add_intent", "Create an executable intent (or initial goal when node_type='goal') with optional prerequisite_facts and asset anchors.",
		`{"type":"object","required":["title"],"properties":{"node_type":{"type":"string","enum":["intent","goal"]},"title":{"type":"string"},"body":{"type":"string"},"parent_node_id":{"type":"string"},"prerequisite_facts":{"type":"array","items":{"type":"string"}},"anchor_asset_ids":{"type":"array","items":{"type":"string"}}}}`,
		[]string{RoleGoals, RolePlanner, RoleMain},
		func(ctx context.Context, c CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				NodeType          string   `json:"node_type"`
				Title             string   `json:"title"`
				Body              string   `json:"body"`
				ParentNodeID      string   `json:"parent_node_id"`
				PrerequisiteFacts []string `json:"prerequisite_facts"`
				AnchorAssetIDs    []string `json:"anchor_asset_ids"`
			}
			if err := json.Unmarshal(args, &p); err != nil || p.Title == "" {
				return nil, false, errors.New("title is required")
			}
			nt := "intent"
			if c.AgentRole == RoleGoals && p.NodeType == "goal" {
				nt = "goal"
			}
			n, err := r.repo.CreateNode(ctx, graph.NodeInput{
				OperationID:       c.OperationID,
				NodeType:          nt,
				Title:             p.Title,
				Body:              p.Body,
				ParentNodeID:      p.ParentNodeID,
				EdgeType:          "spawns",
				PrerequisiteFacts: p.PrerequisiteFacts,
				AnchorAssetIDs:    p.AnchorAssetIDs,
			})
			return n, true, err
		})

	// 5. add_hint
	r.add("add_hint", "Attach a tactical hint node anchored to an exploration node or asset.",
		`{"type":"object","required":["title","body"],"properties":{"title":{"type":"string"},"body":{"type":"string"},"parent_node_id":{"type":"string"},"anchor_asset_ids":{"type":"array","items":{"type":"string"}}}}`,
		[]string{RolePlanner, RoleWorker, RoleMain},
		func(ctx context.Context, c CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				Title          string   `json:"title"`
				Body           string   `json:"body"`
				ParentNodeID   string   `json:"parent_node_id"`
				AnchorAssetIDs []string `json:"anchor_asset_ids"`
			}
			if err := json.Unmarshal(args, &p); err != nil || p.Title == "" {
				return nil, false, errors.New("title is required")
			}
			n, err := r.repo.CreateNode(ctx, graph.NodeInput{
				OperationID: c.OperationID, NodeType: "hint", Status: "open",
				Title: p.Title, Body: p.Body, ParentNodeID: p.ParentNodeID,
				EdgeType: "derived_from", AnchorAssetIDs: p.AnchorAssetIDs,
			})
			return n, true, err
		})

	// 6. prove_goal
	r.add("prove_goal", "Mark a goal node as proven linked via proves edges from supporting facts or findings.",
		`{"type":"object","required":["goal_node_id","summary"],"properties":{"goal_node_id":{"type":"string"},"evidence_node_ids":{"type":"array","items":{"type":"string"}},"summary":{"type":"string"}}}`,
		[]string{RolePlanner, RoleMain},
		func(ctx context.Context, c CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				GoalNodeID      string   `json:"goal_node_id"`
				EvidenceNodeIDs []string `json:"evidence_node_ids"`
				Summary         string   `json:"summary"`
			}
			if err := json.Unmarshal(args, &p); err != nil || p.GoalNodeID == "" {
				return nil, false, errors.New("goal_node_id is required")
			}
			err := r.repo.ProveGoal(ctx, c.OperationID, p.GoalNodeID, p.EvidenceNodeIDs, p.Summary)
			return map[string]string{"status": "proven", "goal_node_id": p.GoalNodeID}, true, err
		})

	// 7. update_todolist
	r.add("update_todolist", "Persist the Planner's multi-round prerequisite-gated todolist across stateless wake-ups.",
		`{"type":"object","required":["round_number","items"],"properties":{"round_number":{"type":"integer"},"items":{"type":"array","items":{"type":"object"}}}}`,
		[]string{RolePlanner},
		func(ctx context.Context, c CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				RoundNumber int             `json:"round_number"`
				Items       json.RawMessage `json:"items"`
			}
			if err := json.Unmarshal(args, &p); err != nil {
				return nil, false, err
			}
			err := r.repo.SaveTodolist(ctx, c.OperationID, p.RoundNumber, p.Items)
			return map[string]any{"saved": true, "round_number": p.RoundNumber}, false, err
		})

	// =========================================================================
	// DOMAIN 2: ASSET GRAPH, COVERAGE & FACT MEMORY (7 TOOLS)
	// =========================================================================

	// 8. insert_assets
	r.add("insert_assets", "Upsert discovered hosts, ports, web apps, or endpoints into the Workspace Asset Graph.",
		`{"type":"object","required":["assets"],"properties":{"assets":{"type":"array","items":{"type":"object","required":["asset_type","canonical_value"],"properties":{"asset_type":{"type":"string","enum":["root_domain","subdomain","ip","port_service","web_app","endpoint"]},"canonical_value":{"type":"string"},"host":{"type":"string"},"port":{"type":"integer"},"parent_asset_id":{"type":"string"}}}}}}`,
		[]string{RoleGoals, RolePlanner, RoleWorker, RoleMain},
		func(ctx context.Context, c CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				Assets []graph.AssetInput `json:"assets"`
			}
			if err := json.Unmarshal(args, &p); err != nil || len(p.Assets) == 0 {
				return nil, false, errors.New("non-empty assets array is required")
			}
			inserted, err := r.repo.UpsertAssets(ctx, c.WorkspaceID, p.Assets)
			return map[string]any{"inserted": inserted}, true, err
		})

	// 9. list_assets
	r.add("list_assets", "List known assets in the current workspace with optional asset_type or host filter.",
		`{"type":"object","properties":{"asset_type":{"type":"string"},"host_filter":{"type":"string"}}}`, allRead,
		func(ctx context.Context, c CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				AssetType  string `json:"asset_type"`
				HostFilter string `json:"host_filter"`
			}
			_ = json.Unmarshal(args, &p)
			list, err := r.repo.ListAssets(ctx, c.WorkspaceID, p.AssetType, p.HostFilter)
			return map[string]any{"assets": list}, false, err
		})

	// 10. list_untested_assets
	r.add("list_untested_assets", "Return workspace assets with zero exploration anchors in this operation (Attack Surface Coverage gap).",
		`{"type":"object","properties":{}}`, allRead,
		func(ctx context.Context, c CallContext, _ json.RawMessage) (any, bool, error) {
			list, err := r.repo.ListUntestedAssets(ctx, c.WorkspaceID, c.OperationID)
			return map[string]any{"untested_assets": list}, false, err
		})

	// 11. list_workspaces
	r.add("list_workspaces", "List workspaces and active scope rule counts.",
		`{"type":"object","properties":{}}`, allRead,
		func(ctx context.Context, _ CallContext, _ json.RawMessage) (any, bool, error) {
			list, err := r.repo.ListWorkspaces(ctx)
			return map[string]any{"workspaces": list}, false, err
		})

	// 12. record_fact
	r.add("record_fact", "Record a verified technical fact node with causal yields edge and asset anchors.",
		`{"type":"object","required":["title","body"],"properties":{"title":{"type":"string"},"body":{"type":"string"},"parent_node_id":{"type":"string"},"anchor_asset_ids":{"type":"array","items":{"type":"string"}}}}`,
		[]string{RolePlanner, RoleWorker, RoleMain, RoleRetester},
		func(ctx context.Context, c CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				Title          string   `json:"title"`
				Body           string   `json:"body"`
				ParentNodeID   string   `json:"parent_node_id"`
				AnchorAssetIDs []string `json:"anchor_asset_ids"`
			}
			if err := json.Unmarshal(args, &p); err != nil || p.Title == "" {
				return nil, false, errors.New("title is required")
			}
			n, err := r.repo.CreateNode(ctx, graph.NodeInput{
				OperationID: c.OperationID, NodeType: "fact", Status: "done",
				Title: p.Title, Body: p.Body, ParentNodeID: p.ParentNodeID,
				EdgeType: "yields", AnchorAssetIDs: p.AnchorAssetIDs,
			})
			return n, true, err
		})

	// 13. list_facts
	r.add("list_facts", "List all verified fact nodes discovered in the current operation.",
		`{"type":"object","properties":{}}`, allRead,
		func(ctx context.Context, c CallContext, _ json.RawMessage) (any, bool, error) {
			list, err := r.repo.ListNodesByType(ctx, c.OperationID, "fact")
			return map[string]any{"facts": list}, false, err
		})

	// 14. record_intelligence
	r.add("record_intelligence", "Attach structured technology-stack or authentication intelligence metadata to an asset.",
		`{"type":"object","required":["asset_id","intelligence"],"properties":{"asset_id":{"type":"string"},"intelligence":{"type":"object"}}}`,
		[]string{RolePlanner, RoleWorker, RoleMain},
		func(ctx context.Context, _ CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				AssetID      string         `json:"asset_id"`
				Intelligence map[string]any `json:"intelligence"`
			}
			if err := json.Unmarshal(args, &p); err != nil || p.AssetID == "" {
				return nil, false, errors.New("asset_id is required")
			}
			err := r.repo.RecordAssetIntelligence(ctx, p.AssetID, p.Intelligence)
			return map[string]string{"status": "recorded", "asset_id": p.AssetID}, false, err
		})

	// =========================================================================
	// DOMAIN 3: VULNERABILITY, EVIDENCE & FINDING CASES LIFECYCLE (9 TOOLS)
	// =========================================================================

	// 15. report_finding
	r.add("report_finding", "Record a verified security finding linked to an exploration node, asset, case, and optional HTTP traffic_record_id.",
		`{"type":"object","required":["title","severity","proof_markdown"],"properties":{"title":{"type":"string"},"severity":{"type":"string","enum":["critical","high","medium","low","info"]},"proof_markdown":{"type":"string"},"case_id":{"type":"string"},"asset_id":{"type":"string"},"traffic_record_id":{"type":"string"},"parent_node_id":{"type":"string"}}}`,
		[]string{RoleWorker, RolePlanner, RoleMain, RoleRetester},
		func(ctx context.Context, c CallContext, args json.RawMessage) (any, bool, error) {
			var p graph.FindingInput
			if err := json.Unmarshal(args, &p); err != nil || p.Title == "" {
				return nil, false, errors.New("title, severity, and proof_markdown are required")
			}
			p.WorkspaceID = c.WorkspaceID
			p.OperationID = c.OperationID
			rec, err := r.repo.ReportFinding(ctx, p)
			return rec, true, err
		})

	// 16. update_finding_report
	r.add("update_finding_report", "Update proof markdown, severity, or retest_status (reproducible|fixed|unconfirmed) on an existing finding.",
		`{"type":"object","required":["finding_id"],"properties":{"finding_id":{"type":"string"},"severity":{"type":"string"},"proof_markdown":{"type":"string"},"retest_status":{"type":"string","enum":["unverified","reproducible","fixed","unconfirmed"]}}}`,
		[]string{RoleWorker, RolePlanner, RoleMain, RoleRetester},
		func(ctx context.Context, _ CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				FindingID     string `json:"finding_id"`
				Severity      string `json:"severity"`
				ProofMarkdown string `json:"proof_markdown"`
				RetestStatus  string `json:"retest_status"`
			}
			if err := json.Unmarshal(args, &p); err != nil || p.FindingID == "" {
				return nil, false, errors.New("finding_id is required")
			}
			err := r.repo.UpdateFinding(ctx, p.FindingID, p.Severity, p.ProofMarkdown, p.RetestStatus)
			return map[string]string{"status": "updated", "finding_id": p.FindingID}, true, err
		})

	// 17. update_finding_case_report
	r.add("update_finding_case_report", "Create or update a root-cause Finding Case (deduplicated vulnerability folder) with CWE and CVSS.",
		`{"type":"object","required":["title","severity"],"properties":{"case_id":{"type":"string"},"title":{"type":"string"},"cwe_id":{"type":"string"},"severity":{"type":"string","enum":["critical","high","medium","low","info"]},"cvss_score":{"type":"number"},"cvss_vector":{"type":"string"},"status":{"type":"string"},"remediation_md":{"type":"string"}}}`,
		[]string{RolePlanner, RoleWorker, RoleMain, RoleRetester},
		func(ctx context.Context, c CallContext, args json.RawMessage) (any, bool, error) {
			var p graph.FindingCaseInput
			if err := json.Unmarshal(args, &p); err != nil || p.Title == "" {
				return nil, false, errors.New("title and severity are required")
			}
			p.WorkspaceID = c.WorkspaceID
			rec, err := r.repo.UpsertFindingCase(ctx, p)
			return rec, true, err
		})

	// 18. search_finding_duplicates
	r.add("search_finding_duplicates", "Search workspace findings to prevent duplicate reporting of the same root vulnerability.",
		`{"type":"object","required":["query"],"properties":{"query":{"type":"string"}}}`, allRead,
		func(ctx context.Context, c CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				Query string `json:"query"`
			}
			_ = json.Unmarshal(args, &p)
			list, err := r.repo.SearchFindingDuplicates(ctx, c.WorkspaceID, p.Query)
			return map[string]any{"matches": list}, false, err
		})

	// 19. list_findings
	r.add("list_findings", "List all findings across the current workspace.",
		`{"type":"object","properties":{}}`, allRead,
		func(ctx context.Context, c CallContext, _ json.RawMessage) (any, bool, error) {
			list, err := r.repo.ListFindings(ctx, c.WorkspaceID, "")
			return map[string]any{"findings": list}, false, err
		})

	// 20. list_task_findings
	r.add("list_task_findings", "List findings recorded within the active operation.",
		`{"type":"object","properties":{}}`, allRead,
		func(ctx context.Context, c CallContext, _ json.RawMessage) (any, bool, error) {
			list, err := r.repo.ListFindings(ctx, c.WorkspaceID, c.OperationID)
			return map[string]any{"findings": list}, false, err
		})

	// 21. get_finding_record
	r.add("get_finding_record", "Fetch complete details and proof markdown for a specific finding_id.",
		`{"type":"object","required":["finding_id"],"properties":{"finding_id":{"type":"string"}}}`, allRead,
		func(ctx context.Context, _ CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				FindingID string `json:"finding_id"`
			}
			if err := json.Unmarshal(args, &p); err != nil || p.FindingID == "" {
				return nil, false, errors.New("finding_id is required")
			}
			rec, err := r.repo.GetFinding(ctx, p.FindingID)
			return rec, false, err
		})

	// 22. get_finding_case
	r.add("get_finding_case", "Fetch a root-cause Finding Case and all child findings grouped inside it.",
		`{"type":"object","required":["case_id"],"properties":{"case_id":{"type":"string"}}}`, allRead,
		func(ctx context.Context, _ CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				CaseID string `json:"case_id"`
			}
			if err := json.Unmarshal(args, &p); err != nil || p.CaseID == "" {
				return nil, false, errors.New("case_id is required")
			}
			d, err := r.repo.GetFindingCase(ctx, p.CaseID)
			return d, false, err
		})

	// 23. get_finding_traffic
	r.add("get_finding_traffic", "Fetch captured HTTP request/response metadata and SHA-256 evidence digests bound to a finding.",
		`{"type":"object","required":["finding_id"],"properties":{"finding_id":{"type":"string"}}}`, allRead,
		func(ctx context.Context, _ CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				FindingID string `json:"finding_id"`
			}
			if err := json.Unmarshal(args, &p); err != nil || p.FindingID == "" {
				return nil, false, errors.New("finding_id is required")
			}
			tr, err := r.repo.GetFindingTraffic(ctx, p.FindingID)
			return tr, false, err
		})

	// =========================================================================
	// DOMAIN 4: SWARM TRACE SEARCH & CROSS-OPERATION RECALL (9 TOOLS)
	// =========================================================================

	// 24. search_all_worker_traces
	r.add("search_all_worker_traces", "Full-text search sibling worker tool traces in this operation to avoid duplicate reconnaissance.",
		`{"type":"object","required":["query"],"properties":{"query":{"type":"string"},"limit":{"type":"integer"}}}`, allRead,
		func(ctx context.Context, c CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				Query string `json:"query"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(args, &p)
			hits, err := r.repo.SearchWorkerTraces(ctx, c.OperationID, p.Query, p.Limit)
			for i := range hits {
				hits[i].OutputText = WrapUntrustedOutput("worker_trace_snippet", hits[i].OutputText)
			}
			return map[string]any{"matches": hits}, false, err
		})

	// 25. list_worker_traces
	r.add("list_worker_traces", "List all worker execution runs and statuses for the active operation.",
		`{"type":"object","properties":{}}`, allRead,
		func(ctx context.Context, c CallContext, _ json.RawMessage) (any, bool, error) {
			runs, err := r.repo.ListWorkerRuns(ctx, c.OperationID)
			return map[string]any{"worker_runs": runs}, false, err
		})

	// 26. get_worker_trace
	r.add("get_worker_trace", "List step-by-step tool calls recorded under a specific worker_run_id.",
		`{"type":"object","required":["worker_run_id"],"properties":{"worker_run_id":{"type":"string"}}}`, allRead,
		func(ctx context.Context, _ CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				WorkerRunID string `json:"worker_run_id"`
			}
			if err := json.Unmarshal(args, &p); err != nil || p.WorkerRunID == "" {
				return nil, false, errors.New("worker_run_id is required")
			}
			steps, err := r.repo.GetWorkerTraces(ctx, p.WorkerRunID)
			for i := range steps {
				steps[i].OutputText = WrapUntrustedOutput("worker_trace_step", steps[i].OutputText)
			}
			return map[string]any{"steps": steps}, false, err
		})

	// 27. get_worker_output (Wrapped in 128-Bit Crypto-Canary Framing!)
	r.add("get_worker_output", "Retrieve the full raw output of a specific trace_id wrapped in Crypto-Canary untrusted framing.",
		`{"type":"object","required":["trace_id"],"properties":{"trace_id":{"type":"string"}}}`, allRead,
		func(ctx context.Context, _ CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				TraceID string `json:"trace_id"`
			}
			if err := json.Unmarshal(args, &p); err != nil || p.TraceID == "" {
				return nil, false, errors.New("trace_id is required")
			}
			tr, err := r.repo.GetWorkerTraceOutput(ctx, p.TraceID)
			if err != nil {
				return nil, false, err
			}
			return WrapUntrustedOutput("trace:"+tr.ToolName, tr.OutputText), false, nil
		})

	// 28. get_task_graph
	r.add("get_task_graph", "Inspect the Exploration Graph overview of another operation in the same workspace.",
		`{"type":"object","required":["target_operation_id"],"properties":{"target_operation_id":{"type":"string"}}}`, allRead,
		func(ctx context.Context, c CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				TargetOpID string `json:"target_operation_id"`
			}
			if err := json.Unmarshal(args, &p); err != nil || p.TargetOpID == "" {
				return nil, false, errors.New("target_operation_id is required")
			}
			if err := r.verifyWorkspaceMatch(ctx, c.WorkspaceID, p.TargetOpID); err != nil {
				return nil, false, err
			}
			ov, err := r.repo.GetGraphOverview(ctx, p.TargetOpID); return ov, false, err
		})

	// 29. get_task_node_detail
	r.add("get_task_node_detail", "Inspect a specific node from another operation in the same workspace.",
		`{"type":"object","required":["target_operation_id","node_id"],"properties":{"target_operation_id":{"type":"string"},"node_id":{"type":"string"}}}`, allRead,
		func(ctx context.Context, c CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				TargetOpID string `json:"target_operation_id"`
				NodeID     string `json:"node_id"`
			}
			if err := json.Unmarshal(args, &p); err != nil || p.TargetOpID == "" || p.NodeID == "" {
				return nil, false, errors.New("target_operation_id and node_id are required")
			}
			if err := r.verifyWorkspaceMatch(ctx, c.WorkspaceID, p.TargetOpID); err != nil {
				return nil, false, err
			}
			d, err := r.repo.GetNodeDetail(ctx, p.TargetOpID, p.NodeID); return d, false, err
		})

	// 30. list_task_worker_traces
	r.add("list_task_worker_traces", "List worker runs from another operation in the same workspace.",
		`{"type":"object","required":["target_operation_id"],"properties":{"target_operation_id":{"type":"string"}}}`, allRead,
		func(ctx context.Context, c CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				TargetOpID string `json:"target_operation_id"`
			}
			if err := json.Unmarshal(args, &p); err != nil || p.TargetOpID == "" {
				return nil, false, errors.New("target_operation_id is required")
			}
			if err := r.verifyWorkspaceMatch(ctx, c.WorkspaceID, p.TargetOpID); err != nil {
				return nil, false, err
			}
			runs, err := r.repo.ListWorkerRuns(ctx, p.TargetOpID)
			return map[string]any{"worker_runs": runs}, false, err
		})

	// 31. get_task_worker_trace
	r.add("get_task_worker_trace", "Fetch trace steps from a worker run in another same-workspace operation.",
		`{"type":"object","required":["target_operation_id","worker_run_id"],"properties":{"target_operation_id":{"type":"string"},"worker_run_id":{"type":"string"}}}`, allRead,
		func(ctx context.Context, c CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				TargetOpID  string `json:"target_operation_id"`
				WorkerRunID string `json:"worker_run_id"`
			}
			if err := json.Unmarshal(args, &p); err != nil || p.TargetOpID == "" || p.WorkerRunID == "" {
				return nil, false, errors.New("target_operation_id and worker_run_id are required")
			}
			if err := r.verifyWorkspaceMatch(ctx, c.WorkspaceID, p.TargetOpID); err != nil {
				return nil, false, err
			}
			steps, err := r.repo.GetWorkerTraces(ctx, p.WorkerRunID)
			for i := range steps {
				steps[i].OutputText = WrapUntrustedOutput("cross_op_trace", steps[i].OutputText)
			}
			return map[string]any{"steps": steps}, false, err
		})

	// 32. spawn_followup_operation (Governance Safe: created in 'pending' state awaiting operator start!)
	r.add("spawn_followup_operation", "Create a scoped follow-up operation in 'pending' state inside the current workspace.",
		`{"type":"object","required":["name","goal_prompt"],"properties":{"name":{"type":"string"},"goal_prompt":{"type":"string"}}}`,
		[]string{RolePlanner, RoleMain},
		func(ctx context.Context, c CallContext, args json.RawMessage) (any, bool, error) {
			var p struct {
				Name       string `json:"name"`
				GoalPrompt string `json:"goal_prompt"`
			}
			if err := json.Unmarshal(args, &p); err != nil || p.Name == "" || p.GoalPrompt == "" {
				return nil, false, errors.New("name and goal_prompt are required")
			}
			op, err := r.repo.CreateOperation(ctx, c.WorkspaceID, p.Name, p.GoalPrompt, "quiet", 2, 300000, 50, nil)
			return op, false, err
		})
}

func (r *Registry) verifyWorkspaceMatch(ctx context.Context, expectedWorkspaceID, targetOpID string) error {
	op, err := r.repo.GetOperation(ctx, targetOpID)
	if err != nil {
		return err
	}
	if op.WorkspaceID != expectedWorkspaceID {
		return errors.New("cross-workspace access forbidden")
	}
	return nil
}

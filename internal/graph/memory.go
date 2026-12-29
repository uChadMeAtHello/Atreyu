package graph

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// MemoryRepo is a thread-safe in-memory Dual-Graph implementation enabling
// deterministic multi-worker swarm concurrency testing under `go test -race`.
type MemoryRepo struct {
	mu         sync.RWMutex
	seq        atomic.Int64
	workspaces []WorkspaceSummary
	operations map[string]OperationRecord
	assets     map[string]AssetRecord
	nodes      map[string]ExplorationNode
	nodeOrder  []string
	edges      []ExplorationEdge
	anchors    map[string]map[string]bool // nodeID -> assetID -> true
	todolists  map[string]PlannerTodolist
	workerRuns map[string]WorkerRunRecord
	traces     []WorkerTraceRecord
	findings   map[string]FindingRecord
	cases      map[string]FindingCaseRecord
}

func NewMemoryRepo() *MemoryRepo {
	return &MemoryRepo{
		workspaces: []WorkspaceSummary{{ID: "ws-default", Name: "Default Operations", Description: "US Sovereign Guarded", ScopeRuleCount: 3}},
		operations: make(map[string]OperationRecord),
		assets:     make(map[string]AssetRecord),
		nodes:      make(map[string]ExplorationNode),
		anchors:    make(map[string]map[string]bool),
		todolists:  make(map[string]PlannerTodolist),
		workerRuns: make(map[string]WorkerRunRecord),
		findings:   make(map[string]FindingRecord),
		cases:      make(map[string]FindingCaseRecord),
	}
}

func (m *MemoryRepo) nextID(prefix string) string {
	return fmt.Sprintf("%s-%04d", prefix, m.seq.Add(1))
}

func (m *MemoryRepo) ListWorkspaces(_ context.Context) ([]WorkspaceSummary, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]WorkspaceSummary, len(m.workspaces))
	copy(out, m.workspaces)
	return out, nil
}

func (m *MemoryRepo) CreateOperation(_ context.Context, workspaceID, name, goalPrompt, noiseProfile string, maxWorkers, maxTokens, maxTurns int, _ *string) (OperationRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	op := OperationRecord{
		ID:              m.nextID("op"),
		WorkspaceID:     workspaceID,
		Name:            name,
		GoalPrompt:      goalPrompt,
		Status:          "pending",
		NoiseProfile:    noiseProfile,
		MaxWorkers:      maxWorkers,
		BudgetTokensMax: maxTokens,
		BudgetTurnsMax:  maxTurns,
		CreatedAt:       time.Now().UTC(),
	}
	m.operations[op.ID] = op
	return op, nil
}

func (m *MemoryRepo) GetOperation(_ context.Context, opID string) (OperationRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	op, ok := m.operations[opID]
	if !ok {
		return OperationRecord{}, errors.New("operation not found")
	}
	return op, nil
}

func (m *MemoryRepo) ListOperations(_ context.Context, workspaceID string) ([]OperationRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []OperationRecord
	for _, op := range m.operations {
		if workspaceID == "" || op.WorkspaceID == workspaceID {
			out = append(out, op)
		}
	}
	return out, nil
}

func (m *MemoryRepo) UpdateOperationStatus(_ context.Context, opID, status string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	op, ok := m.operations[opID]
	if !ok {
		return errors.New("operation not found")
	}
	op.Status = status
	m.operations[opID] = op
	return nil
}

func (m *MemoryRepo) UpsertAssets(_ context.Context, workspaceID string, assets []AssetInput) ([]AssetRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []AssetRecord
	for _, in := range assets {
		fp, _ := json.Marshal(emptyMapIfNil(in.Fingerprint))
		rec := AssetRecord{
			ID:               m.nextID("asset"),
			WorkspaceID:      workspaceID,
			ParentAssetID:    in.ParentAssetID,
			AssetType:        in.AssetType,
			CanonicalValue:   in.CanonicalValue,
			Host:             in.Host,
			Port:             in.Port,
			FingerprintJSON:  fp,
			EnrichmentStatus: "pending",
			DiscoveredAt:     time.Now().UTC(),
		}
		for existingID, ex := range m.assets {
			if ex.WorkspaceID == workspaceID && ex.AssetType == in.AssetType && ex.CanonicalValue == in.CanonicalValue {
				rec.ID = existingID
				break
			}
		}
		m.assets[rec.ID] = rec
		out = append(out, rec)
	}
	return out, nil
}

func (m *MemoryRepo) ListAssets(_ context.Context, workspaceID, assetType, hostFilter string) ([]AssetRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []AssetRecord
	for _, a := range m.assets {
		if a.WorkspaceID != workspaceID {
			continue
		}
		if assetType != "" && a.AssetType != assetType {
			continue
		}
		if hostFilter != "" && !containsFold(a.CanonicalValue, hostFilter) && !containsFold(a.Host, hostFilter) {
			continue
		}
		out = append(out, a)
	}
	return out, nil
}

func (m *MemoryRepo) ListUntestedAssets(_ context.Context, workspaceID, operationID string) ([]AssetRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	tested := make(map[string]bool)
	for nodeID, assetSet := range m.anchors {
		if n, ok := m.nodes[nodeID]; ok && n.OperationID == operationID {
			for aid := range assetSet {
				tested[aid] = true
			}
		}
	}
	var out []AssetRecord
	for _, a := range m.assets {
		if a.WorkspaceID == workspaceID && !tested[a.ID] {
			out = append(out, a)
		}
	}
	return out, nil
}

func (m *MemoryRepo) RecordAssetIntelligence(_ context.Context, assetID string, intel map[string]any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.assets[assetID]
	if !ok {
		return errors.New("asset not found")
	}
	b, _ := json.Marshal(emptyMapIfNil(intel))
	a.FingerprintJSON = b
	a.EnrichmentStatus = "enriched"
	m.assets[assetID] = a
	return nil
}

func (m *MemoryRepo) CreateNode(_ context.Context, in NodeInput) (ExplorationNode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := in.Status
	if st == "" {
		st = "open"
	}
	meta, _ := json.Marshal(emptyMapIfNil(in.Metadata))
	prereqs := make([]string, len(in.PrerequisiteFacts))
	copy(prereqs, in.PrerequisiteFacts)

	node := ExplorationNode{
		ID:                m.nextID("node"),
		OperationID:       in.OperationID,
		NodeType:          in.NodeType,
		Status:            st,
		Title:             in.Title,
		Body:              in.Body,
		PrerequisiteFacts: prereqs,
		MetadataJSON:      meta,
		CreatedAt:         time.Now().UTC(),
	}
	m.nodes[node.ID] = node
	m.nodeOrder = append(m.nodeOrder, node.ID)

	if in.ParentNodeID != "" {
		et := in.EdgeType
		if et == "" {
			et = "spawns"
		}
		m.edges = append(m.edges, ExplorationEdge{
			ID: m.nextID("edge"), OperationID: in.OperationID,
			FromNodeID: in.ParentNodeID, ToNodeID: node.ID, EdgeType: et,
		})
	}
	if len(in.AnchorAssetIDs) > 0 {
		if m.anchors[node.ID] == nil {
			m.anchors[node.ID] = make(map[string]bool)
		}
		for _, aid := range in.AnchorAssetIDs {
			if aid != "" {
				m.anchors[node.ID][aid] = true
			}
		}
	}
	return node, nil
}

func (m *MemoryRepo) UpdateNodeStatus(_ context.Context, nodeID, status, bodyAppend string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[nodeID]
	if !ok {
		return errors.New("node not found")
	}
	n.Status = status
	if bodyAppend != "" {
		n.Body = strings.TrimSpace(n.Body + "\n" + bodyAppend)
	}
	m.nodes[nodeID] = n
	return nil
}

func (m *MemoryRepo) CreateEdge(_ context.Context, opID, fromID, toID, edgeType string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.edges = append(m.edges, ExplorationEdge{
		ID: m.nextID("edge"), OperationID: opID,
		FromNodeID: fromID, ToNodeID: toID, EdgeType: edgeType,
	})
	return nil
}

func (m *MemoryRepo) AnchorNodeToAssets(_ context.Context, _, nodeID string, assetIDs []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.anchors[nodeID] == nil {
		m.anchors[nodeID] = make(map[string]bool)
	}
	for _, aid := range assetIDs {
		m.anchors[nodeID][aid] = true
	}
	return nil
}

func (m *MemoryRepo) GetGraphOverview(ctx context.Context, opID string) (GraphOverview, error) {
	op, err := m.GetOperation(ctx, opID)
	if err != nil {
		return GraphOverview{}, err
	}
	untested, _ := m.ListUntestedAssets(ctx, op.WorkspaceID, opID)
	allAssets, _ := m.ListAssets(ctx, op.WorkspaceID, "", "")

	m.mu.RLock()
	defer m.mu.RUnlock()

	ov := GraphOverview{
		OperationID:         opID,
		NodeCountsByType:    map[string]int{},
		GoalCountsByStatus:  map[string]int{},
		IntentCountsByState: map[string]int{},
		TotalWorkspaceAsset: len(allAssets),
		UntestedAssetCount:  len(untested),
	}
	for _, id := range m.nodeOrder {
		n := m.nodes[id]
		if n.OperationID != opID {
			continue
		}
		ov.NodeCountsByType[n.NodeType]++
		if n.NodeType == "goal" {
			ov.GoalCountsByStatus[n.Status]++
			if n.Status == "open" {
				ov.OpenGoals = append(ov.OpenGoals, n)
			}
		}
		if n.NodeType == "intent" {
			ov.IntentCountsByState[n.Status]++
			if n.Status == "open" || n.Status == "claimed" {
				ov.OpenIntents = append(ov.OpenIntents, n)
			}
		}
	}
	if ov.TotalWorkspaceAsset > 0 {
		ov.CoveragePercent = float64(ov.TotalWorkspaceAsset-ov.UntestedAssetCount) / float64(ov.TotalWorkspaceAsset) * 100.0
	}
	return ov, nil
}

func (m *MemoryRepo) GetNodeDetail(_ context.Context, opID, nodeID string) (NodeDetail, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n, ok := m.nodes[nodeID]
	if !ok || n.OperationID != opID {
		return NodeDetail{}, errors.New("node not found")
	}
	d := NodeDetail{Node: n}
	for _, e := range m.edges {
		if e.OperationID == opID {
			if e.FromNodeID == nodeID {
				d.OutboundEdges = append(d.OutboundEdges, e)
			} else if e.ToNodeID == nodeID {
				d.InboundEdges = append(d.InboundEdges, e)
			}
		}
	}
	for aid := range m.anchors[nodeID] {
		if a, ok := m.assets[aid]; ok {
			d.AnchoredAssets = append(d.AnchoredAssets, a)
		}
	}
	return d, nil
}

func (m *MemoryRepo) ListNodesByType(_ context.Context, opID, nodeType string) ([]ExplorationNode, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []ExplorationNode
	for _, id := range m.nodeOrder {
		n := m.nodes[id]
		if n.OperationID == opID && (nodeType == "" || n.NodeType == nodeType) {
			out = append(out, n)
		}
	}
	return out, nil
}

func (m *MemoryRepo) ProveGoal(ctx context.Context, opID, goalNodeID string, evidenceNodeIDs []string, summary string) error {
	if err := m.UpdateNodeStatus(ctx, goalNodeID, "proven", summary); err != nil {
		return err
	}
	for _, ev := range evidenceNodeIDs {
		if ev != "" {
			_ = m.CreateEdge(ctx, opID, ev, goalNodeID, "proves")
		}
	}
	return nil
}

func (m *MemoryRepo) GetTodolist(_ context.Context, opID string) (PlannerTodolist, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if td, ok := m.todolists[opID]; ok {
		return td, nil
	}
	return PlannerTodolist{OperationID: opID, RoundNumber: 1, ItemsJSON: json.RawMessage(`[]`)}, nil
}

func (m *MemoryRepo) SaveTodolist(_ context.Context, opID string, round int, items json.RawMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]byte, len(items))
	copy(cp, items)
	m.todolists[opID] = PlannerTodolist{OperationID: opID, RoundNumber: round, ItemsJSON: cp, UpdatedAt: time.Now().UTC()}
	return nil
}

func (m *MemoryRepo) ClaimNextIntent(_ context.Context, opID string, _ int) (*ClaimedIntent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var facts []ExplorationNode
	for _, id := range m.nodeOrder {
		n := m.nodes[id]
		if n.OperationID == opID && n.NodeType == "fact" {
			facts = append(facts, n)
		}
	}

	for _, id := range m.nodeOrder {
		n := m.nodes[id]
		if n.OperationID == opID && n.NodeType == "intent" && n.Status == "open" {
			if !PrerequisitesSatisfied(n.PrerequisiteFacts, facts) {
				continue
			}
			runID := m.nextID("wrun")
			n.Status = "claimed"
			n.ClaimedByWorkerID = runID
			m.nodes[id] = n
			m.workerRuns[runID] = WorkerRunRecord{
				ID: runID, OperationID: opID, IntentNodeID: n.ID,
				Status: "running", StartedAt: time.Now().UTC(),
			}
			var anchored []AssetRecord
			for aid := range m.anchors[n.ID] {
				if a, ok := m.assets[aid]; ok {
					anchored = append(anchored, a)
				}
			}
			return &ClaimedIntent{WorkerRunID: runID, Intent: n, AnchoredAssets: anchored}, nil
		}
	}
	return nil, nil
}

func (m *MemoryRepo) FinishWorkerRun(_ context.Context, workerRunID, intentNodeID, runStatus, intentStatus, summary string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if wr, ok := m.workerRuns[workerRunID]; ok {
		now := time.Now().UTC()
		wr.Status = runStatus
		wr.Summary = summary
		wr.FinishedAt = &now
		m.workerRuns[workerRunID] = wr
	}
	if n, ok := m.nodes[intentNodeID]; ok {
		n.Status = intentStatus
		m.nodes[intentNodeID] = n
	}
	return nil
}

func (m *MemoryRepo) AppendWorkerTrace(_ context.Context, workerRunID, opID string, stepSeq int, toolName string, args json.RawMessage, output string, exitCode *int) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := m.nextID("trace")
	cp := make([]byte, len(args))
	copy(cp, args)
	m.traces = append(m.traces, WorkerTraceRecord{
		ID: id, WorkerRunID: workerRunID, OperationID: opID,
		StepSeq: stepSeq, ToolName: toolName, ArgsJSON: cp,
		OutputText: output, ExitCode: exitCode, CreatedAt: time.Now().UTC(),
	})
	return id, nil
}

func (m *MemoryRepo) SearchWorkerTraces(_ context.Context, opID, query string, limit int) ([]WorkerTraceRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []WorkerTraceRecord
	for _, tr := range m.traces {
		if tr.OperationID == opID && (containsFold(tr.ToolName, query) || containsFold(tr.OutputText, query)) {
			out = append(out, tr)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (m *MemoryRepo) ListWorkerRuns(_ context.Context, opID string) ([]WorkerRunRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []WorkerRunRecord
	for _, wr := range m.workerRuns {
		if wr.OperationID == opID {
			out = append(out, wr)
		}
	}
	return out, nil
}

func (m *MemoryRepo) GetWorkerTraces(_ context.Context, workerRunID string) ([]WorkerTraceRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []WorkerTraceRecord
	for _, tr := range m.traces {
		if tr.WorkerRunID == workerRunID {
			out = append(out, tr)
		}
	}
	return out, nil
}

func (m *MemoryRepo) GetWorkerTraceOutput(_ context.Context, traceID string) (WorkerTraceRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, tr := range m.traces {
		if tr.ID == traceID {
			return tr, nil
		}
	}
	return WorkerTraceRecord{}, errors.New("trace not found")
}

func (m *MemoryRepo) ReportFinding(ctx context.Context, in FindingInput) (FindingRecord, error) {
	node, err := m.CreateNode(ctx, NodeInput{
		OperationID: in.OperationID, NodeType: "finding", Status: "done",
		Title: in.Title, Body: in.ProofMarkdown, ParentNodeID: in.ParentNodeID,
		EdgeType: "yields", AnchorAssetIDs: nonEmptySlice(in.AssetID),
	})
	if err != nil {
		return FindingRecord{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec := FindingRecord{
		ID: m.nextID("find"), CaseID: in.CaseID, OperationID: in.OperationID,
		ExplorationNodeID: node.ID, AssetID: in.AssetID, TrafficRecordID: in.TrafficRecordID,
		Title: in.Title, Severity: in.Severity, ProofMarkdown: in.ProofMarkdown,
		RetestStatus: "unverified", CreatedAt: time.Now().UTC(),
	}
	m.findings[rec.ID] = rec
	return rec, nil
}

func (m *MemoryRepo) UpdateFinding(_ context.Context, findingID, severity, proofMD, retestStatus string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.findings[findingID]
	if !ok {
		return errors.New("finding not found")
	}
	if severity != "" {
		f.Severity = severity
	}
	if proofMD != "" {
		f.ProofMarkdown = proofMD
	}
	if retestStatus != "" {
		f.RetestStatus = retestStatus
	}
	m.findings[findingID] = f
	return nil
}

func (m *MemoryRepo) UpsertFindingCase(_ context.Context, in FindingCaseInput) (FindingCaseRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := in.CaseID
	if id == "" {
		id = m.nextID("case")
	}
	rec := FindingCaseRecord{
		ID: id, WorkspaceID: in.WorkspaceID, Title: in.Title, CWEID: in.CWEID,
		Severity: in.Severity, CVSSScore: in.CVSSScore, CVSSVector: in.CVSSVector,
		Status: in.Status, RemediationMD: in.RemediationMD, CreatedAt: time.Now().UTC(),
	}
	m.cases[id] = rec
	return rec, nil
}

func (m *MemoryRepo) SearchFindingDuplicates(_ context.Context, _, query string) ([]FindingRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []FindingRecord
	for _, f := range m.findings {
		if containsFold(f.Title, query) || containsFold(f.ProofMarkdown, query) {
			out = append(out, f)
		}
	}
	return out, nil
}

func (m *MemoryRepo) ListFindings(_ context.Context, _, operationID string) ([]FindingRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []FindingRecord
	for _, f := range m.findings {
		if operationID == "" || f.OperationID == operationID {
			out = append(out, f)
		}
	}
	return out, nil
}

func (m *MemoryRepo) GetFinding(_ context.Context, findingID string) (FindingRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	f, ok := m.findings[findingID]
	if !ok {
		return FindingRecord{}, errors.New("finding not found")
	}
	return f, nil
}

func (m *MemoryRepo) GetFindingCase(_ context.Context, caseID string) (FindingCaseDetail, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.cases[caseID]
	if !ok {
		return FindingCaseDetail{}, errors.New("case not found")
	}
	var list []FindingRecord
	for _, f := range m.findings {
		if f.CaseID == caseID {
			list = append(list, f)
		}
	}
	return FindingCaseDetail{Case: c, Findings: list}, nil
}

func (m *MemoryRepo) GetFindingTraffic(_ context.Context, findingID string) (map[string]any, error) {
	return map[string]any{"finding_id": findingID, "bound_traffic": nil}, nil
}

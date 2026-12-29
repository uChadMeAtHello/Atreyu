package graph

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"atreyu/internal/db"

	"github.com/jackc/pgx/v5"
)

// PostgresRepo implements Repository against PostgreSQL 16 using parameterized SQL,
// FOR UPDATE SKIP LOCKED atomic worker claiming, and GIN full-text trace search.
type PostgresRepo struct {
	store *db.Store
}

func NewPostgresRepo(store *db.Store) *PostgresRepo {
	return &PostgresRepo{store: store}
}

func (r *PostgresRepo) ListWorkspaces(ctx context.Context) ([]WorkspaceSummary, error) {
	rows, err := r.store.Pool.Query(ctx, `
		SELECT w.id::text, w.name, w.description, COUNT(sr.id)
		FROM workspaces w
		LEFT JOIN scope_rules sr ON sr.workspace_id = w.id
		GROUP BY w.id, w.name, w.description
		ORDER BY w.created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []WorkspaceSummary
	for rows.Next() {
		var ws WorkspaceSummary
		if err := rows.Scan(&ws.ID, &ws.Name, &ws.Description, &ws.ScopeRuleCount); err != nil {
			return nil, err
		}
		out = append(out, ws)
	}
	return out, rows.Err()
}

func (r *PostgresRepo) CreateOperation(
	ctx context.Context,
	workspaceID, name, goalPrompt, noiseProfile string,
	maxWorkers, maxTokens, maxTurns int,
	createdBy *string,
) (OperationRecord, error) {
	if noiseProfile == "" {
		noiseProfile = "quiet"
	}
	if maxWorkers <= 0 {
		maxWorkers = 2
	}
	var op OperationRecord
	err := r.store.Pool.QueryRow(ctx, `
		INSERT INTO operations (
			workspace_id, name, goal_prompt, status, noise_profile,
			max_workers, budget_tokens_max, budget_turns_max, created_by
		) VALUES ($1, $2, $3, 'pending', $4, $5, $6, $7, $8)
		RETURNING id::text, workspace_id::text, name, goal_prompt, status,
		          noise_profile, max_workers, budget_tokens_max, budget_tokens_used,
		          budget_turns_max, budget_turns_used, created_at
	`, workspaceID, strings.TrimSpace(name), strings.TrimSpace(goalPrompt), noiseProfile,
		maxWorkers, maxTokens, maxTurns, createdBy).Scan(
		&op.ID, &op.WorkspaceID, &op.Name, &op.GoalPrompt, &op.Status,
		&op.NoiseProfile, &op.MaxWorkers, &op.BudgetTokensMax, &op.BudgetTokensUsed,
		&op.BudgetTurnsMax, &op.BudgetTurnsUsed, &op.CreatedAt,
	)
	return op, err
}

func (r *PostgresRepo) GetOperation(ctx context.Context, opID string) (OperationRecord, error) {
	var op OperationRecord
	err := r.store.Pool.QueryRow(ctx, `
		SELECT id::text, workspace_id::text, name, goal_prompt, status,
		       noise_profile, max_workers, budget_tokens_max, budget_tokens_used,
		       budget_turns_max, budget_turns_used, created_at
		FROM operations WHERE id = $1
	`, opID).Scan(
		&op.ID, &op.WorkspaceID, &op.Name, &op.GoalPrompt, &op.Status,
		&op.NoiseProfile, &op.MaxWorkers, &op.BudgetTokensMax, &op.BudgetTokensUsed,
		&op.BudgetTurnsMax, &op.BudgetTurnsUsed, &op.CreatedAt,
	)
	return op, err
}

func (r *PostgresRepo) ListOperations(ctx context.Context, workspaceID string) ([]OperationRecord, error) {
	q := `
		SELECT id::text, workspace_id::text, name, goal_prompt, status,
		       noise_profile, max_workers, budget_tokens_max, budget_tokens_used,
		       budget_turns_max, budget_turns_used, created_at
		FROM operations
		WHERE ($1 = '' OR workspace_id::text = $1)
		ORDER BY created_at DESC LIMIT 50`
	rows, err := r.store.Pool.Query(ctx, q, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []OperationRecord
	for rows.Next() {
		var op OperationRecord
		if err := rows.Scan(
			&op.ID, &op.WorkspaceID, &op.Name, &op.GoalPrompt, &op.Status,
			&op.NoiseProfile, &op.MaxWorkers, &op.BudgetTokensMax, &op.BudgetTokensUsed,
			&op.BudgetTurnsMax, &op.BudgetTurnsUsed, &op.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, op)
	}
	return out, rows.Err()
}

func (r *PostgresRepo) UpdateOperationStatus(ctx context.Context, opID, status string) error {
	_, err := r.store.Pool.Exec(ctx, `
		UPDATE operations
		SET status = $2,
		    started_at   = CASE WHEN $2 = 'running' AND started_at IS NULL THEN NOW() ELSE started_at END,
		    completed_at = CASE WHEN $2 IN ('completed', 'failed', 'cancelled') THEN NOW() ELSE completed_at END
		WHERE id = $1
	`, opID, status)
	return err
}

func (r *PostgresRepo) UpsertAssets(ctx context.Context, workspaceID string, assets []AssetInput) ([]AssetRecord, error) {
	var out []AssetRecord
	for _, a := range assets {
		fp, _ := json.Marshal(emptyMapIfNil(a.Fingerprint))
		var parentPtr *string
		if a.ParentAssetID != "" {
			parentPtr = &a.ParentAssetID
		}
		var rec AssetRecord
		var parentOut string
		err := r.store.Pool.QueryRow(ctx, `
			INSERT INTO assets (workspace_id, parent_asset_id, asset_type, canonical_value, host, port, fingerprint_json)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (workspace_id, asset_type, canonical_value)
			DO UPDATE SET
				host = EXCLUDED.host,
				port = COALESCE(EXCLUDED.port, assets.port),
				fingerprint_json = assets.fingerprint_json || EXCLUDED.fingerprint_json
			RETURNING id::text, workspace_id::text, COALESCE(parent_asset_id::text, ''),
			          asset_type, canonical_value, host, port, fingerprint_json, enrichment_status, discovered_at
		`, workspaceID, parentPtr, a.AssetType, strings.TrimSpace(a.CanonicalValue), a.Host, a.Port, fp).Scan(
			&rec.ID, &rec.WorkspaceID, &parentOut, &rec.AssetType, &rec.CanonicalValue,
			&rec.Host, &rec.Port, &rec.FingerprintJSON, &rec.EnrichmentStatus, &rec.DiscoveredAt,
		)
		if err != nil {
			return nil, fmt.Errorf("upsert asset %q: %w", a.CanonicalValue, err)
		}
		rec.ParentAssetID = parentOut
		out = append(out, rec)
	}
	return out, nil
}

func (r *PostgresRepo) ListAssets(ctx context.Context, workspaceID, assetType, hostFilter string) ([]AssetRecord, error) {
	rows, err := r.store.Pool.Query(ctx, `
		SELECT id::text, workspace_id::text, COALESCE(parent_asset_id::text, ''),
		       asset_type, canonical_value, host, port, fingerprint_json, enrichment_status, discovered_at
		FROM assets
		WHERE workspace_id = $1
		  AND ($2 = '' OR asset_type = $2)
		  AND ($3 = '' OR host ILIKE '%' || $3 || '%' OR canonical_value ILIKE '%' || $3 || '%')
		ORDER BY discovered_at ASC LIMIT 200
	`, workspaceID, assetType, hostFilter)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAssetRows(rows)
}

func (r *PostgresRepo) ListUntestedAssets(ctx context.Context, workspaceID, operationID string) ([]AssetRecord, error) {
	rows, err := r.store.Pool.Query(ctx, `
		SELECT a.id::text, a.workspace_id::text, COALESCE(a.parent_asset_id::text, ''),
		       a.asset_type, a.canonical_value, a.host, a.port, a.fingerprint_json, a.enrichment_status, a.discovered_at
		FROM assets a
		LEFT JOIN anchors an ON an.asset_id = a.id AND an.operation_id = $2
		WHERE a.workspace_id = $1
		  AND an.asset_id IS NULL
		ORDER BY a.discovered_at ASC LIMIT 200
	`, workspaceID, operationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAssetRows(rows)
}

func (r *PostgresRepo) RecordAssetIntelligence(ctx context.Context, assetID string, intel map[string]any) error {
	b, _ := json.Marshal(emptyMapIfNil(intel))
	_, err := r.store.Pool.Exec(ctx, `
		UPDATE assets
		SET fingerprint_json = fingerprint_json || $2::jsonb,
		    enrichment_status = 'enriched'
		WHERE id = $1
	`, assetID, b)
	return err
}

func (r *PostgresRepo) CreateNode(ctx context.Context, in NodeInput) (ExplorationNode, error) {
	status := in.Status
	if status == "" {
		status = "open"
	}
	prereqBytes, _ := json.Marshal(emptySliceIfNil(in.PrerequisiteFacts))
	metaBytes, _ := json.Marshal(emptyMapIfNil(in.Metadata))

	tx, err := r.store.Pool.Begin(ctx)
	if err != nil {
		return ExplorationNode{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var node ExplorationNode
	var rawPrereqs []byte
	err = tx.QueryRow(ctx, `
		INSERT INTO exploration_nodes (
			operation_id, node_type, status, title, body, prerequisite_facts_json, metadata_json
		) VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id::text, operation_id::text, node_type, status, title, body,
		          prerequisite_facts_json, metadata_json, created_at
	`, in.OperationID, in.NodeType, status, strings.TrimSpace(in.Title), in.Body, prereqBytes, metaBytes).Scan(
		&node.ID, &node.OperationID, &node.NodeType, &node.Status, &node.Title, &node.Body,
		&rawPrereqs, &node.MetadataJSON, &node.CreatedAt,
	)
	if err != nil {
		return ExplorationNode{}, err
	}
	_ = json.Unmarshal(rawPrereqs, &node.PrerequisiteFacts)

	if in.ParentNodeID != "" {
		edgeType := in.EdgeType
		if edgeType == "" {
			edgeType = "spawns"
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO exploration_edges (operation_id, from_node_id, to_node_id, edge_type)
			VALUES ($1, $2, $3, $4)
			ON CONFLICT DO NOTHING
		`, in.OperationID, in.ParentNodeID, node.ID, edgeType)
		if err != nil {
			return ExplorationNode{}, err
		}
	}

	for _, aid := range in.AnchorAssetIDs {
		if strings.TrimSpace(aid) == "" {
			continue
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO anchors (operation_id, exploration_node_id, asset_id)
			VALUES ($1, $2, $3)
			ON CONFLICT DO NOTHING
		`, in.OperationID, node.ID, aid)
		if err != nil {
			return ExplorationNode{}, err
		}
	}

	return node, tx.Commit(ctx)
}

func (r *PostgresRepo) UpdateNodeStatus(ctx context.Context, nodeID, status, bodyAppend string) error {
	_, err := r.store.Pool.Exec(ctx, `
		UPDATE exploration_nodes
		SET status = $2,
		    body = CASE WHEN $3 = '' THEN body ELSE body || E'\n' || $3 END,
		    updated_at = NOW()
		WHERE id = $1
	`, nodeID, status, bodyAppend)
	return err
}

func (r *PostgresRepo) CreateEdge(ctx context.Context, opID, fromID, toID, edgeType string) error {
	_, err := r.store.Pool.Exec(ctx, `
		INSERT INTO exploration_edges (operation_id, from_node_id, to_node_id, edge_type)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT DO NOTHING
	`, opID, fromID, toID, edgeType)
	return err
}

func (r *PostgresRepo) AnchorNodeToAssets(ctx context.Context, opID, nodeID string, assetIDs []string) error {
	for _, aid := range assetIDs {
		if _, err := r.store.Pool.Exec(ctx, `
			INSERT INTO anchors (operation_id, exploration_node_id, asset_id)
			VALUES ($1, $2, $3) ON CONFLICT DO NOTHING
		`, opID, nodeID, aid); err != nil {
			return err
		}
	}
	return nil
}

func (r *PostgresRepo) GetGraphOverview(ctx context.Context, opID string) (GraphOverview, error) {
	op, err := r.GetOperation(ctx, opID)
	if err != nil {
		return GraphOverview{}, err
	}

	ov := GraphOverview{
		OperationID:         opID,
		NodeCountsByType:    map[string]int{},
		GoalCountsByStatus:  map[string]int{},
		IntentCountsByState: map[string]int{},
	}

	rows, err := r.store.Pool.Query(ctx, `
		SELECT id::text, operation_id::text, node_type, status, title, body,
		       prerequisite_facts_json, metadata_json, COALESCE(claimed_by_worker_id::text, ''), created_at
		FROM exploration_nodes WHERE operation_id = $1 ORDER BY created_at ASC
	`, opID)
	if err != nil {
		return ov, err
	}
	defer rows.Close()

	for rows.Next() {
		n, err := scanSingleNode(rows)
		if err != nil {
			return ov, err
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

	_ = r.store.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM assets WHERE workspace_id = $1", op.WorkspaceID).Scan(&ov.TotalWorkspaceAsset)
	_ = r.store.Pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM assets a
		LEFT JOIN anchors an ON an.asset_id = a.id AND an.operation_id = $2
		WHERE a.workspace_id = $1 AND an.asset_id IS NULL
	`, op.WorkspaceID, opID).Scan(&ov.UntestedAssetCount)

	if ov.TotalWorkspaceAsset > 0 {
		tested := ov.TotalWorkspaceAsset - ov.UntestedAssetCount
		ov.CoveragePercent = (float64(tested) / float64(ov.TotalWorkspaceAsset)) * 100.0
	}
	return ov, nil
}

func (r *PostgresRepo) GetNodeDetail(ctx context.Context, opID, nodeID string) (NodeDetail, error) {
	var detail NodeDetail
	var rawPrereqs []byte
	err := r.store.Pool.QueryRow(ctx, `
		SELECT id::text, operation_id::text, node_type, status, title, body,
		       prerequisite_facts_json, metadata_json, COALESCE(claimed_by_worker_id::text, ''), created_at
		FROM exploration_nodes WHERE operation_id = $1 AND id = $2
	`, opID, nodeID).Scan(
		&detail.Node.ID, &detail.Node.OperationID, &detail.Node.NodeType, &detail.Node.Status,
		&detail.Node.Title, &detail.Node.Body, &rawPrereqs, &detail.Node.MetadataJSON,
		&detail.Node.ClaimedByWorkerID, &detail.Node.CreatedAt,
	)
	if err != nil {
		return detail, err
	}
	_ = json.Unmarshal(rawPrereqs, &detail.Node.PrerequisiteFacts)

	edgeRows, err := r.store.Pool.Query(ctx, `
		SELECT id::text, operation_id::text, from_node_id::text, to_node_id::text, edge_type
		FROM exploration_edges
		WHERE operation_id = $1 AND (from_node_id = $2 OR to_node_id = $2)
	`, opID, nodeID)
	if err == nil {
		defer edgeRows.Close()
		for edgeRows.Next() {
			var e ExplorationEdge
			if edgeRows.Scan(&e.ID, &e.OperationID, &e.FromNodeID, &e.ToNodeID, &e.EdgeType) == nil {
				if e.FromNodeID == nodeID {
					detail.OutboundEdges = append(detail.OutboundEdges, e)
				} else {
					detail.InboundEdges = append(detail.InboundEdges, e)
				}
			}
		}
	}

	assetRows, err := r.store.Pool.Query(ctx, `
		SELECT a.id::text, a.workspace_id::text, COALESCE(a.parent_asset_id::text, ''),
		       a.asset_type, a.canonical_value, a.host, a.port, a.fingerprint_json, a.enrichment_status, a.discovered_at
		FROM anchors an JOIN assets a ON a.id = an.asset_id
		WHERE an.operation_id = $1 AND an.exploration_node_id = $2
	`, opID, nodeID)
	if err == nil {
		defer assetRows.Close()
		detail.AnchoredAssets, _ = scanAssetRows(assetRows)
	}
	return detail, nil
}

func (r *PostgresRepo) ListNodesByType(ctx context.Context, opID, nodeType string) ([]ExplorationNode, error) {
	rows, err := r.store.Pool.Query(ctx, `
		SELECT id::text, operation_id::text, node_type, status, title, body,
		       prerequisite_facts_json, metadata_json, COALESCE(claimed_by_worker_id::text, ''), created_at
		FROM exploration_nodes
		WHERE operation_id = $1 AND ($2 = '' OR node_type = $2)
		ORDER BY created_at ASC
	`, opID, nodeType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ExplorationNode
	for rows.Next() {
		n, err := scanSingleNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (r *PostgresRepo) ProveGoal(ctx context.Context, opID, goalNodeID string, evidenceNodeIDs []string, summary string) error {
	if err := r.UpdateNodeStatus(ctx, goalNodeID, "proven", summary); err != nil {
		return err
	}
	for _, evID := range evidenceNodeIDs {
		if evID != "" && evID != goalNodeID {
			_ = r.CreateEdge(ctx, opID, evID, goalNodeID, "proves")
		}
	}
	return nil
}

func (r *PostgresRepo) GetTodolist(ctx context.Context, opID string) (PlannerTodolist, error) {
	var td PlannerTodolist
	err := r.store.Pool.QueryRow(ctx, `
		SELECT operation_id::text, round_number, items_json, updated_at
		FROM planner_todolists WHERE operation_id = $1
	`, opID).Scan(&td.OperationID, &td.RoundNumber, &td.ItemsJSON, &td.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return PlannerTodolist{OperationID: opID, RoundNumber: 1, ItemsJSON: json.RawMessage(`[]`)}, nil
	}
	return td, err
}

func (r *PostgresRepo) SaveTodolist(ctx context.Context, opID string, round int, items json.RawMessage) error {
	if len(items) == 0 || !json.Valid(items) {
		items = json.RawMessage(`[]`)
	}
	_, err := r.store.Pool.Exec(ctx, `
		INSERT INTO planner_todolists (operation_id, round_number, items_json, updated_at)
		VALUES ($1, $2, $3, NOW())
		ON CONFLICT (operation_id)
		DO UPDATE SET round_number = EXCLUDED.round_number, items_json = EXCLUDED.items_json, updated_at = NOW()
	`, opID, round, items)
	return err
}

// ClaimNextIntent atomically locks open intents via FOR UPDATE SKIP LOCKED and claims
// the first intent whose prerequisite_facts_json are satisfied.
func (r *PostgresRepo) ClaimNextIntent(ctx context.Context, opID string, intentTokenBudget int) (*ClaimedIntent, error) {
	facts, err := r.ListNodesByType(ctx, opID, "fact")
	if err != nil {
		return nil, err
	}

	tx, err := r.store.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx, `
		SELECT id::text, operation_id::text, node_type, status, title, body,
		       prerequisite_facts_json, metadata_json, COALESCE(claimed_by_worker_id::text, ''), created_at
		FROM exploration_nodes
		WHERE operation_id = $1 AND node_type = 'intent' AND status = 'open'
		ORDER BY created_at ASC
		FOR UPDATE SKIP LOCKED
	`, opID)
	if err != nil {
		return nil, err
	}

	var chosen *ExplorationNode
	for rows.Next() {
		cand, scanErr := scanSingleNode(rows)
		if scanErr == nil && PrerequisitesSatisfied(cand.PrerequisiteFacts, facts) {
			chosen = &cand
			break
		}
	}
	rows.Close()

	if chosen == nil {
		return nil, nil
	}

	if intentTokenBudget <= 0 {
		intentTokenBudget = 80000
	}
	var workerRunID string
	err = tx.QueryRow(ctx, `
		INSERT INTO worker_runs (operation_id, intent_node_id, status, budget_tokens_max)
		VALUES ($1, $2, 'running', $3)
		RETURNING id::text
	`, opID, chosen.ID, intentTokenBudget).Scan(&workerRunID)
	if err != nil {
		return nil, err
	}

	_, err = tx.Exec(ctx, `
		UPDATE exploration_nodes
		SET status = 'claimed', claimed_by_worker_id = $2, updated_at = NOW()
		WHERE id = $1
	`, chosen.ID, workerRunID)
	if err != nil {
		return nil, err
	}
	chosen.Status = "claimed"
	chosen.ClaimedByWorkerID = workerRunID

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	detail, _ := r.GetNodeDetail(ctx, opID, chosen.ID)
	return &ClaimedIntent{
		WorkerRunID:    workerRunID,
		Intent:         *chosen,
		AnchoredAssets: detail.AnchoredAssets,
	}, nil
}

func (r *PostgresRepo) FinishWorkerRun(ctx context.Context, workerRunID, intentNodeID, runStatus, intentStatus, summary string) error {
	tx, err := r.store.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `
		UPDATE worker_runs SET status = $2, summary = $3, finished_at = NOW() WHERE id = $1
	`, workerRunID, runStatus, summary); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE exploration_nodes SET status = $2, updated_at = NOW() WHERE id = $1
	`, intentNodeID, intentStatus); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *PostgresRepo) AppendWorkerTrace(
	ctx context.Context,
	workerRunID, opID string,
	stepSeq int,
	toolName string,
	args json.RawMessage,
	output string,
	exitCode *int,
) (string, error) {
	if len(args) == 0 || !json.Valid(args) {
		args = json.RawMessage(`{}`)
	}
	var id string
	err := r.store.Pool.QueryRow(ctx, `
		INSERT INTO worker_traces (worker_run_id, operation_id, step_seq, tool_name, args_json, output_text, exit_code)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id::text
	`, workerRunID, opID, stepSeq, toolName, args, output, exitCode).Scan(&id)
	return id, err
}

func (r *PostgresRepo) SearchWorkerTraces(ctx context.Context, opID, query string, limit int) ([]WorkerTraceRecord, error) {
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	rows, err := r.store.Pool.Query(ctx, `
		SELECT id::text, worker_run_id::text, operation_id::text, step_seq,
		       tool_name, args_json, LEFT(output_text, 600), exit_code, created_at
		FROM worker_traces
		WHERE operation_id = $1
		  AND (to_tsvector('english', tool_name || ' ' || output_text) @@ plainto_tsquery('english', $2)
		       OR output_text ILIKE '%' || $2 || '%'
		       OR tool_name ILIKE '%' || $2 || '%')
		ORDER BY created_at DESC LIMIT $3
	`, opID, query, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTraceRows(rows)
}

func (r *PostgresRepo) ListWorkerRuns(ctx context.Context, opID string) ([]WorkerRunRecord, error) {
	rows, err := r.store.Pool.Query(ctx, `
		SELECT id::text, operation_id::text, intent_node_id::text, status,
		       budget_tokens_used, turns_used, summary, started_at, finished_at
		FROM worker_runs WHERE operation_id = $1 ORDER BY started_at DESC LIMIT 100
	`, opID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []WorkerRunRecord
	for rows.Next() {
		var wr WorkerRunRecord
		if err := rows.Scan(&wr.ID, &wr.OperationID, &wr.IntentNodeID, &wr.Status,
			&wr.BudgetTokensUsed, &wr.TurnsUsed, &wr.Summary, &wr.StartedAt, &wr.FinishedAt); err != nil {
			return nil, err
		}
		out = append(out, wr)
	}
	return out, rows.Err()
}

func (r *PostgresRepo) GetWorkerTraces(ctx context.Context, workerRunID string) ([]WorkerTraceRecord, error) {
	rows, err := r.store.Pool.Query(ctx, `
		SELECT id::text, worker_run_id::text, operation_id::text, step_seq,
		       tool_name, args_json, LEFT(output_text, 600), exit_code, created_at
		FROM worker_traces WHERE worker_run_id = $1 ORDER BY step_seq ASC
	`, workerRunID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTraceRows(rows)
}

func (r *PostgresRepo) GetWorkerTraceOutput(ctx context.Context, traceID string) (WorkerTraceRecord, error) {
	var tr WorkerTraceRecord
	err := r.store.Pool.QueryRow(ctx, `
		SELECT id::text, worker_run_id::text, operation_id::text, step_seq,
		       tool_name, args_json, output_text, exit_code, created_at
		FROM worker_traces WHERE id = $1
	`, traceID).Scan(&tr.ID, &tr.WorkerRunID, &tr.OperationID, &tr.StepSeq,
		&tr.ToolName, &tr.ArgsJSON, &tr.OutputText, &tr.ExitCode, &tr.CreatedAt)
	return tr, err
}

func (r *PostgresRepo) ReportFinding(ctx context.Context, in FindingInput) (FindingRecord, error) {
	node, err := r.CreateNode(ctx, NodeInput{
		OperationID:    in.OperationID,
		NodeType:       "finding",
		Status:         "done",
		Title:          in.Title,
		Body:           in.ProofMarkdown,
		ParentNodeID:   in.ParentNodeID,
		EdgeType:       "yields",
		AnchorAssetIDs: nonEmptySlice(in.AssetID),
	})
	if err != nil {
		return FindingRecord{}, err
	}

	var casePtr, assetPtr, trafficPtr *string
	if in.CaseID != "" {
		casePtr = &in.CaseID
	}
	if in.AssetID != "" {
		assetPtr = &in.AssetID
	}
	if in.TrafficRecordID != "" {
		trafficPtr = &in.TrafficRecordID
	}

	var rec FindingRecord
	err = r.store.Pool.QueryRow(ctx, `
		INSERT INTO findings (
			case_id, operation_id, exploration_node_id, asset_id,
			traffic_record_id, title, severity, proof_markdown
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id::text, COALESCE(case_id::text, ''), operation_id::text,
		          COALESCE(exploration_node_id::text, ''), COALESCE(asset_id::text, ''),
		          COALESCE(traffic_record_id::text, ''), title, severity, proof_markdown,
		          retest_status, created_at
	`, casePtr, in.OperationID, node.ID, assetPtr, trafficPtr, in.Title, in.Severity, in.ProofMarkdown).Scan(
		&rec.ID, &rec.CaseID, &rec.OperationID, &rec.ExplorationNodeID, &rec.AssetID,
		&rec.TrafficRecordID, &rec.Title, &rec.Severity, &rec.ProofMarkdown, &rec.RetestStatus, &rec.CreatedAt,
	)
	return rec, err
}

func (r *PostgresRepo) UpdateFinding(ctx context.Context, findingID, severity, proofMD, retestStatus string) error {
	_, err := r.store.Pool.Exec(ctx, `
		UPDATE findings
		SET severity         = CASE WHEN $2 = '' THEN severity ELSE $2 END,
		    proof_markdown   = CASE WHEN $3 = '' THEN proof_markdown ELSE $3 END,
		    retest_status    = CASE WHEN $4 = '' THEN retest_status ELSE $4 END,
		    last_retested_at = CASE WHEN $4 <> '' THEN NOW() ELSE last_retested_at END
		WHERE id = $1
	`, findingID, severity, proofMD, retestStatus)
	return err
}

func (r *PostgresRepo) UpsertFindingCase(ctx context.Context, in FindingCaseInput) (FindingCaseRecord, error) {
	if in.Status == "" {
		in.Status = "open"
	}
	var rec FindingCaseRecord
	if in.CaseID != "" {
		err := r.store.Pool.QueryRow(ctx, `
			UPDATE finding_cases
			SET title = $2, cwe_id = $3, severity = $4, cvss_score = $5,
			    cvss_vector = $6, status = $7, remediation_md = $8, updated_at = NOW()
			WHERE id = $1
			RETURNING id::text, workspace_id::text, title, cwe_id, severity, cvss_score, cvss_vector, status, remediation_md, created_at
		`, in.CaseID, in.Title, in.CWEID, in.Severity, in.CVSSScore, in.CVSSVector, in.Status, in.RemediationMD).Scan(
			&rec.ID, &rec.WorkspaceID, &rec.Title, &rec.CWEID, &rec.Severity, &rec.CVSSScore, &rec.CVSSVector, &rec.Status, &rec.RemediationMD, &rec.CreatedAt,
		)
		return rec, err
	}
	err := r.store.Pool.QueryRow(ctx, `
		INSERT INTO finding_cases (workspace_id, title, cwe_id, severity, cvss_score, cvss_vector, status, remediation_md)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id::text, workspace_id::text, title, cwe_id, severity, cvss_score, cvss_vector, status, remediation_md, created_at
	`, in.WorkspaceID, in.Title, in.CWEID, in.Severity, in.CVSSScore, in.CVSSVector, in.Status, in.RemediationMD).Scan(
		&rec.ID, &rec.WorkspaceID, &rec.Title, &rec.CWEID, &rec.Severity, &rec.CVSSScore, &rec.CVSSVector, &rec.Status, &rec.RemediationMD, &rec.CreatedAt,
	)
	return rec, err
}

func (r *PostgresRepo) SearchFindingDuplicates(ctx context.Context, workspaceID, query string) ([]FindingRecord, error) {
	rows, err := r.store.Pool.Query(ctx, `
		SELECT f.id::text, COALESCE(f.case_id::text, ''), f.operation_id::text,
		       COALESCE(f.exploration_node_id::text, ''), COALESCE(f.asset_id::text, ''),
		       COALESCE(f.traffic_record_id::text, ''), f.title, f.severity, f.proof_markdown,
		       f.retest_status, f.created_at
		FROM findings f JOIN operations o ON o.id = f.operation_id
		WHERE o.workspace_id = $1 AND (f.title ILIKE '%' || $2 || '%' OR f.proof_markdown ILIKE '%' || $2 || '%')
		ORDER BY f.created_at DESC LIMIT 25
	`, workspaceID, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFindingRows(rows)
}

func (r *PostgresRepo) ListFindings(ctx context.Context, workspaceID, operationID string) ([]FindingRecord, error) {
	rows, err := r.store.Pool.Query(ctx, `
		SELECT f.id::text, COALESCE(f.case_id::text, ''), f.operation_id::text,
		       COALESCE(f.exploration_node_id::text, ''), COALESCE(f.asset_id::text, ''),
		       COALESCE(f.traffic_record_id::text, ''), f.title, f.severity, f.proof_markdown,
		       f.retest_status, f.created_at
		FROM findings f JOIN operations o ON o.id = f.operation_id
		WHERE ($1 = '' OR o.workspace_id::text = $1)
		  AND ($2 = '' OR f.operation_id::text = $2)
		ORDER BY f.created_at DESC LIMIT 100
	`, workspaceID, operationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFindingRows(rows)
}

func (r *PostgresRepo) GetFinding(ctx context.Context, findingID string) (FindingRecord, error) {
	var rec FindingRecord
	err := r.store.Pool.QueryRow(ctx, `
		SELECT id::text, COALESCE(case_id::text, ''), operation_id::text,
		       COALESCE(exploration_node_id::text, ''), COALESCE(asset_id::text, ''),
		       COALESCE(traffic_record_id::text, ''), title, severity, proof_markdown,
		       retest_status, created_at
		FROM findings WHERE id = $1
	`, findingID).Scan(
		&rec.ID, &rec.CaseID, &rec.OperationID, &rec.ExplorationNodeID, &rec.AssetID,
		&rec.TrafficRecordID, &rec.Title, &rec.Severity, &rec.ProofMarkdown, &rec.RetestStatus, &rec.CreatedAt,
	)
	return rec, err
}

func (r *PostgresRepo) GetFindingCase(ctx context.Context, caseID string) (FindingCaseDetail, error) {
	var d FindingCaseDetail
	err := r.store.Pool.QueryRow(ctx, `
		SELECT id::text, workspace_id::text, title, cwe_id, severity, cvss_score, cvss_vector, status, remediation_md, created_at
		FROM finding_cases WHERE id = $1
	`, caseID).Scan(
		&d.Case.ID, &d.Case.WorkspaceID, &d.Case.Title, &d.Case.CWEID, &d.Case.Severity,
		&d.Case.CVSSScore, &d.Case.CVSSVector, &d.Case.Status, &d.Case.RemediationMD, &d.Case.CreatedAt,
	)
	if err != nil {
		return d, err
	}
	rows, err := r.store.Pool.Query(ctx, `
		SELECT id::text, COALESCE(case_id::text, ''), operation_id::text,
		       COALESCE(exploration_node_id::text, ''), COALESCE(asset_id::text, ''),
		       COALESCE(traffic_record_id::text, ''), title, severity, proof_markdown,
		       retest_status, created_at
		FROM findings WHERE case_id = $1 ORDER BY created_at ASC
	`, caseID)
	if err == nil {
		defer rows.Close()
		d.Findings, _ = scanFindingRows(rows)
	}
	return d, nil
}

func (r *PostgresRepo) GetFindingTraffic(ctx context.Context, findingID string) (map[string]any, error) {
	var trID, scheme, host, method, path, reqHash, respHash string
	var port int
	var status *int
	err := r.store.Pool.QueryRow(ctx, `
		SELECT t.id::text, t.scheme, t.host, t.port, t.method, t.path_and_query,
		       t.status_code, COALESCE(t.req_blob_sha256, ''), COALESCE(t.resp_blob_sha256, '')
		FROM findings f JOIN traffic_records t ON t.id = f.traffic_record_id
		WHERE f.id = $1
	`, findingID).Scan(&trID, &scheme, &host, &port, &method, &path, &status, &reqHash, &respHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return map[string]any{"finding_id": findingID, "bound_traffic": nil}, nil
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"traffic_record_id": trID,
		"origin":            fmt.Sprintf("%s://%s:%d", scheme, host, port),
		"method":            method,
		"path_and_query":    path,
		"status_code":       status,
		"req_blob_sha256":   reqHash,
		"resp_blob_sha256":  respHash,
	}, nil
}

func scanAssetRows(rows pgx.Rows) ([]AssetRecord, error) {
	var out []AssetRecord
	for rows.Next() {
		var a AssetRecord
		if err := rows.Scan(&a.ID, &a.WorkspaceID, &a.ParentAssetID, &a.AssetType,
			&a.CanonicalValue, &a.Host, &a.Port, &a.FingerprintJSON, &a.EnrichmentStatus, &a.DiscoveredAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func scanSingleNode(rows pgx.Rows) (ExplorationNode, error) {
	var n ExplorationNode
	var rawPrereqs []byte
	err := rows.Scan(&n.ID, &n.OperationID, &n.NodeType, &n.Status, &n.Title, &n.Body,
		&rawPrereqs, &n.MetadataJSON, &n.ClaimedByWorkerID, &n.CreatedAt)
	if err == nil {
		_ = json.Unmarshal(rawPrereqs, &n.PrerequisiteFacts)
	}
	return n, err
}

func scanTraceRows(rows pgx.Rows) ([]WorkerTraceRecord, error) {
	var out []WorkerTraceRecord
	for rows.Next() {
		var tr WorkerTraceRecord
		if err := rows.Scan(&tr.ID, &tr.WorkerRunID, &tr.OperationID, &tr.StepSeq,
			&tr.ToolName, &tr.ArgsJSON, &tr.OutputText, &tr.ExitCode, &tr.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, tr)
	}
	return out, rows.Err()
}

func scanFindingRows(rows pgx.Rows) ([]FindingRecord, error) {
	var out []FindingRecord
	for rows.Next() {
		var f FindingRecord
		if err := rows.Scan(&f.ID, &f.CaseID, &f.OperationID, &f.ExplorationNodeID,
			&f.AssetID, &f.TrafficRecordID, &f.Title, &f.Severity, &f.ProofMarkdown,
			&f.RetestStatus, &f.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func emptyMapIfNil(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

func emptySliceIfNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonEmptySlice(id string) []string {
	if strings.TrimSpace(id) == "" {
		return nil
	}
	return []string{id}
}

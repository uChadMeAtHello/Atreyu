package tools

import (
	"context"
	"encoding/json"
)

// Phase11Capabilities decouples tools from internal/chains to avoid circular imports.
type Phase11Capabilities interface {
	SynthesizeKillChainsTool(ctx context.Context, workspaceID, operationID string) (any, error)
	GenerateHypothesesTool(ctx context.Context, workspaceID, operationID string) (any, error)
}

// RegisterPhase11Tools attaches Kill-Chain synthesis and Business-Logic Hypothesis
// generation to Planner, MainAgent, and Worker roles (bringing live tools to 38).
func (r *Registry) RegisterPhase11Tools(cap Phase11Capabilities) {
	if cap == nil {
		return
	}

	r.add("synthesize_kill_chains",
		"Correlate Dual-Graph findings, facts, and surface assets into multi-hop MITRE ATT&CK and OWASP attack paths.",
		`{"type":"object","properties":{}}`,
		[]string{RolePlanner, RoleMain, RoleWorker},
		func(ctx context.Context, c CallContext, _ json.RawMessage) (any, bool, error) {
			res, err := cap.SynthesizeKillChainsTool(ctx, c.WorkspaceID, c.OperationID)
			return res, false, err
		})

	r.add("generate_logic_hypotheses",
		"Generate structured, non-destructive business-logic and BOLA/BFLA verification hypotheses from discovered API routes.",
		`{"type":"object","properties":{}}`,
		[]string{RolePlanner, RoleMain, RoleWorker},
		func(ctx context.Context, c CallContext, _ json.RawMessage) (any, bool, error) {
			res, err := cap.GenerateHypothesesTool(ctx, c.WorkspaceID, c.OperationID)
			return res, false, err
		})
}

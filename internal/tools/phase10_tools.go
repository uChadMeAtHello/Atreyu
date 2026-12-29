package tools

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

// Phase10Capabilities decouples tools from internal/personas to prevent import cycles.
type Phase10Capabilities interface {
	RunBOLATool(ctx context.Context, workspaceID, operationID, targetURL, method, highPersonaID, lowPersonaID string) (any, error)
	MintOASTTool(ctx context.Context, workspaceID, operationID, label string) (any, error)
}

// RegisterPhase10Tools attaches Auth-Twin BOLA testing and EchoPost OAST canary minting.
func (r *Registry) RegisterPhase10Tools(cap Phase10Capabilities) {
	if cap == nil {
		return
	}

	r.add("auth_twin_bola_audit",
		"Replay an ROE-scoped URL across High vs. Low/Anonymous workspace personas to detect BOLA/IDOR (CWE-284/CWE-639).",
		`{"type":"object","required":["target_url","high_persona_id"],"properties":{"target_url":{"type":"string"},"method":{"type":"string","enum":["GET","HEAD","POST","OPTIONS"]},"high_persona_id":{"type":"string"},"low_persona_id":{"type":"string"}}}`,
		[]string{RoleWorker, RoleRetester, RoleMain},
		func(ctx context.Context, c CallContext, rawArgs json.RawMessage) (any, bool, error) {
			var p struct {
				TargetURL     string `json:"target_url"`
				Method        string `json:"method"`
				HighPersonaID string `json:"high_persona_id"`
				LowPersonaID  string `json:"low_persona_id"`
			}
			if err := json.Unmarshal(rawArgs, &p); err != nil || strings.TrimSpace(p.TargetURL) == "" || strings.TrimSpace(p.HighPersonaID) == "" {
				return nil, false, errors.New("target_url and high_persona_id are required")
			}
			res, err := cap.RunBOLATool(ctx, c.WorkspaceID, c.OperationID, p.TargetURL, p.Method, p.HighPersonaID, p.LowPersonaID)
			return res, true, err
		})

	r.add("echopost_mint_canary",
		"Mint an HMAC-authenticated EchoPost out-of-band callback URL (:8789) to verify blind SSRF or async interactions.",
		`{"type":"object","properties":{"label":{"type":"string"}}}`,
		[]string{RoleWorker, RoleRetester, RoleMain},
		func(ctx context.Context, c CallContext, rawArgs json.RawMessage) (any, bool, error) {
			var p struct {
				Label string `json:"label"`
			}
			_ = json.Unmarshal(rawArgs, &p)
			res, err := cap.MintOASTTool(ctx, c.WorkspaceID, c.OperationID, p.Label)
			return res, false, err
		})
}

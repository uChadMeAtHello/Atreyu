package tools

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

// Phase14Capabilities decouples tools from internal/whitebox to avoid import cycles.
type Phase14Capabilities interface {
	AnalyzeSourceTool(ctx context.Context, workspaceID, operationID, baseOrigin, filename, content string) (any, error)
	ListWhiteboxScansTool(ctx context.Context, workspaceID string) (any, error)
}

// RegisterPhase14Tools attaches Hybrid Source-to-Surface SAST+DAST tools (bringing
// total registered agent tools to 42).
func (r *Registry) RegisterPhase14Tools(cap Phase14Capabilities) {
	if cap == nil {
		return
	}

	r.add("whitebox_analyze_source",
		"Parse source code (Go AST, Express/TS, Python FastAPI/Flask, Spring, ASP.NET) to extract routes, auth-middleware gaps, and SAST sinks into ROE-gated Attack Surface.",
		`{"type":"object","required":["filename","content"],"properties":{"filename":{"type":"string"},"content":{"type":"string"},"base_origin":{"type":"string"}}}`,
		[]string{RolePlanner, RoleMain, RoleWorker},
		func(ctx context.Context, c CallContext, rawArgs json.RawMessage) (any, bool, error) {
			var p struct {
				Filename   string `json:"filename"`
				Content    string `json:"content"`
				BaseOrigin string `json:"base_origin"`
			}
			if err := json.Unmarshal(rawArgs, &p); err != nil || strings.TrimSpace(p.Content) == "" {
				return nil, false, errors.New("filename and content are required")
			}
			res, err := cap.AnalyzeSourceTool(ctx, c.WorkspaceID, c.OperationID, p.BaseOrigin, p.Filename, p.Content)
			return res, true, err
		})

	r.add("list_whitebox_scans",
		"List recent Hybrid Source-to-Surface SAST+DAST scan summaries in the active Workspace.",
		`{"type":"object","properties":{}}`,
		[]string{RolePlanner, RoleMain, RoleMainBTW, RoleWorker, RoleRetester},
		func(ctx context.Context, c CallContext, _ json.RawMessage) (any, bool, error) {
			res, err := cap.ListWhiteboxScansTool(ctx, c.WorkspaceID)
			return res, false, err
		})
}

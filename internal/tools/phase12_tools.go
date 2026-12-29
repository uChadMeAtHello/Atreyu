package tools

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

type Phase12Capabilities interface {
	ForgeReplayTool(ctx context.Context, workspaceID, operationID, targetURL, method string, headers map[string]string, body, baselineTrafficID string) (any, error)
	ExportRegressionTool(ctx context.Context, workspaceID, caseID string) (any, error)
}

func (r *Registry) RegisterPhase12Tools(cap Phase12Capabilities) {
	if cap == nil {
		return
	}

	r.add("packet_forge_replay",
		"Replay a crafted HTTP request (GET/HEAD/POST/PUT/PATCH/OPTIONS) against an ROE-authorized URL and compute a line-by-line diff against a baseline.",
		`{"type":"object","required":["target_url"],"properties":{"target_url":{"type":"string"},"method":{"type":"string","enum":["GET","HEAD","POST","PUT","PATCH","OPTIONS"]},"headers":{"type":"object"},"body":{"type":"string"},"baseline_traffic_id":{"type":"string"}}}`,
		[]string{RoleWorker, RoleRetester, RoleMain},
		func(ctx context.Context, c CallContext, rawArgs json.RawMessage) (any, bool, error) {
			var p struct {
				TargetURL         string            `json:"target_url"`
				Method            string            `json:"method"`
				Headers           map[string]string `json:"headers"`
				Body              string            `json:"body"`
				BaselineTrafficID string            `json:"baseline_traffic_id"`
			}
			if err := json.Unmarshal(rawArgs, &p); err != nil || strings.TrimSpace(p.TargetURL) == "" {
				return nil, false, errors.New("target_url is required")
			}
			res, err := cap.ForgeReplayTool(ctx, c.WorkspaceID, c.OperationID, p.TargetURL, p.Method, p.Headers, p.Body, p.BaselineTrafficID)
			return res, false, err
		})

	r.add("export_case_regression_poc",
		"Generate secret-scrubbed PowerShell (.ps1) and POSIX (.sh) developer remediation verification scripts for a Finding Case or 'all'.",
		`{"type":"object","properties":{"case_id":{"type":"string"}}}`,
		[]string{RolePlanner, RoleMain, RoleWorker, RoleRetester},
		func(ctx context.Context, c CallContext, rawArgs json.RawMessage) (any, bool, error) {
			var p struct {
				CaseID string `json:"case_id"`
			}
			_ = json.Unmarshal(rawArgs, &p)
			res, err := cap.ExportRegressionTool(ctx, c.WorkspaceID, p.CaseID)
			return res, false, err
		})
}

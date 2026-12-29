package tools

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

// SandboxExecutor decouples tools from guard.Pipeline to avoid circular imports.
type SandboxExecutor interface {
	ExecuteGuardedTool(ctx context.Context, workspaceID, operationID, workerRunID, target, binary string, args []string, scriptBody string) (any, error)
}

// RegisterSandboxTools attaches guarded_http_probe and guarded_command_exec to the
// Registry for WorkerAgent and RetesterAgent (bringing live runtime tools to 34).
func (r *Registry) RegisterSandboxTools(exec SandboxExecutor) {
	if exec == nil {
		return
	}

	r.add("guarded_http_probe",
		"Send an ROE-scoped HTTP request through the :8788 MITM Recording Proxy with Crypto-Canary output framing.",
		`{"type":"object","required":["url"],"properties":{"url":{"type":"string"},"method":{"type":"string","enum":["GET","HEAD","POST","PUT","OPTIONS"]},"body":{"type":"string"}}}`,
		[]string{RoleWorker, RoleRetester},
		func(ctx context.Context, c CallContext, rawArgs json.RawMessage) (any, bool, error) {
			var p struct {
				URL    string `json:"url"`
				Method string `json:"method"`
				Body   string `json:"body"`
			}
			if err := json.Unmarshal(rawArgs, &p); err != nil || strings.TrimSpace(p.URL) == "" {
				return nil, false, errors.New("url is required")
			}
			method := strings.ToUpper(strings.TrimSpace(p.Method))
			if method == "" {
				method = "GET"
			}
			curlArgs := []string{"-sS", "-i", "--max-time", "15", "-X", method}
			if p.Body != "" {
				curlArgs = append(curlArgs, "--data-raw", p.Body)
			}
			curlArgs = append(curlArgs, p.URL)

			res, err := exec.ExecuteGuardedTool(ctx, c.WorkspaceID, c.OperationID, c.WorkerRunID, p.URL, "curl", curlArgs, "")
			return res, false, err
		})

	r.add("guarded_command_exec",
		"Execute an allowlisted recon command (curl, nmap, dig, whois, jq, nc, sh) gated by Stage-1 ROE, Stage-2 SHA-256 Judge, and Stage-3 Human Approval.",
		`{"type":"object","required":["target","binary"],"properties":{"target":{"type":"string"},"binary":{"type":"string","enum":["curl","nmap","dig","whois","jq","nc","sh"]},"args":{"type":"array","items":{"type":"string"}},"script_body":{"type":"string"}}}`,
		[]string{RoleWorker, RoleRetester},
		func(ctx context.Context, c CallContext, rawArgs json.RawMessage) (any, bool, error) {
			var p struct {
				Target     string   `json:"target"`
				Binary     string   `json:"binary"`
				Args       []string `json:"args"`
				ScriptBody string   `json:"script_body"`
			}
			if err := json.Unmarshal(rawArgs, &p); err != nil || p.Target == "" || p.Binary == "" {
				return nil, false, errors.New("target and binary are required")
			}
			res, err := exec.ExecuteGuardedTool(ctx, c.WorkspaceID, c.OperationID, c.WorkerRunID, p.Target, p.Binary, p.Args, p.ScriptBody)
			return res, false, err
		})
}

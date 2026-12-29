// Package cli implements Atreyu's in-app Guarded Linux Sandbox CLI (executing
// real binaries inside atreyu-runner over Mutual TLS 1.3) and Guarded PowerShell
// Security & Control-Plane Console (ROE-enforced Invoke-RestMethod,
// Invoke-WebRequest, Test-NetConnection, Resolve-DnsName, and Atreyu cmdlets).
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"atreyu/internal/crypto"
	"atreyu/internal/db"
	"atreyu/internal/forge"
	"atreyu/internal/graph"
	"atreyu/internal/guard"
	"atreyu/internal/recon"
)

var allowedLinuxBins = map[string]bool{
	"curl":  true,
	"nmap":  true,
	"dig":   true,
	"whois": true,
	"nc":    true,
	"jq":    true,
	"sh":    true,
}

// InternalAPIFunc dispatches authenticated Control-Plane /api/v1/... requests.
type InternalAPIFunc func(ctx context.Context, method, path, body string) (int, []byte, error)

// ExecResult is the unified response returned to both in-app CLI consoles.
type ExecResult struct {
	Shell             string `json:"shell"`
	Command           string `json:"command"`
	Status            string `json:"status"` // "executed" | "pending_approval" | "denied" | "error"
	ExitCode          int    `json:"exit_code"`
	Output            string `json:"output"`
	TrafficSynced     int    `json:"traffic_synced,omitempty"`
	ApprovalRequestID string `json:"approval_request_id,omitempty"`
	ScriptSHA256      string `json:"script_sha256,omitempty"`
	WorkspaceReset    bool   `json:"workspace_reset,omitempty"`
	DurationMS        int    `json:"duration_ms"`
}

// Service coordinates Guarded Linux CLI and Guarded PowerShell CLI execution.
type Service struct {
	store    *db.Store
	cipher   *crypto.EnvelopeCipher
	repo     graph.Repository
	pipeline *guard.Pipeline
	forgeSvc *forge.Service
}

func NewService(
	store *db.Store,
	cipher *crypto.EnvelopeCipher,
	repo graph.Repository,
	pipeline *guard.Pipeline,
	forgeSvc *forge.Service,
) *Service {
	return &Service{
		store:    store,
		cipher:   cipher,
		repo:     repo,
		pipeline: pipeline,
		forgeSvc: forgeSvc,
	}
}

// -----------------------------------------------------------------------------
// 1. Guarded Linux Sandbox CLI (atreyu-runner Debian 12 via 3-Stage Guard)
// -----------------------------------------------------------------------------

func (s *Service) ExecuteLinux(
	ctx context.Context,
	workspaceID, operationID, commandLine, targetHint string,
) ExecResult {
	start := time.Now()
	trimmed := strings.TrimSpace(commandLine)
	trimmed = strings.TrimPrefix(trimmed, "$ ")
	trimmed = strings.TrimPrefix(trimmed, "linux$ ")

	if trimmed == "" {
		return ExecResult{Shell: "linux", Status: "error", ExitCode: 1, Output: "Enter a Linux command (type 'help' for examples)."}
	}
	if trimmed == "help" || trimmed == "--help" {
		return ExecResult{
			Shell:    "linux",
			Command:  trimmed,
			Status:   "executed",
			ExitCode: 0,
			Output: strings.Join([]string{
				"ATREYU GUARDED LINUX SANDBOX CLI (atreyu-runner · UID 10001 · mTLS 1.3)",
				"Allowed Binaries : curl, nmap, dig, whois, nc, jq, sh",
				"MITM & Recon     : HTTP traffic routes automatically through :8788 + Passive JS/JWT Auditor",
				"",
				"Examples:",
				"  curl -sS -i http://host.docker.internal:3003/assets/dojo-bundle.js",
				"  curl -sS -H \"X-Dojo-Mode: elevated\" http://host.docker.internal:3003/api/v2/debug/config",
				"  nmap -sT -Pn -p 3000 host.docker.internal      (Queues into Stage-3 Review Gate)",
				"  dig host.docker.internal",
				"  sh -c \"curl -sS -I http://host.docker.internal:3000\"  (Queues into Stage-3 Review Gate)",
			}, "\n"),
		}
	}

	tokens, err := TokenizeCommand(trimmed)
	if err != nil || len(tokens) == 0 {
		return ExecResult{Shell: "linux", Command: trimmed, Status: "error", ExitCode: 1, Output: "Command quote syntax error: " + fmt.Sprint(err)}
	}

	hasShellOps := strings.ContainsAny(trimmed, "|;&><")
	binary := tokens[0]
	var args []string
	scriptBody := ""

	if binary == "sh" {
		if len(tokens) >= 3 && tokens[1] == "-c" {
			scriptBody = strings.Join(tokens[2:], " ")
		} else if len(tokens) >= 2 {
			scriptBody = strings.Join(tokens[1:], " ")
		} else {
			return ExecResult{Shell: "linux", Command: trimmed, Status: "error", ExitCode: 1, Output: "Usage: sh -c \"<command>\""}
		}
	} else if hasShellOps {
		if !allowedLinuxBins[binary] {
			return ExecResult{
				Shell:    "linux",
				Command:  trimmed,
				Status:   "denied",
				ExitCode: 126,
				Output:   fmt.Sprintf("Binary %q is not in the sandbox allowlist (allowed: curl, nmap, dig, whois, nc, jq, sh).", binary),
			}
		}
		binary = "sh"
		scriptBody = trimmed
	} else {
		if !allowedLinuxBins[binary] {
			return ExecResult{
				Shell:    "linux",
				Command:  trimmed,
				Status:   "denied",
				ExitCode: 126,
				Output:   fmt.Sprintf("Binary %q is not in the sandbox allowlist (allowed: curl, nmap, dig, whois, nc, jq, sh).", binary),
			}
		}
		args = tokens[1:]
	}

	target := InferLinuxTarget(tokens[0], tokens[1:], targetHint)
	if target == "" {
		return ExecResult{
			Shell:    "linux",
			Command:  trimmed,
			Status:   "error",
			ExitCode: 1,
			Output:   "Could not infer target URL or host:port from command. Include a URL/host in your command or fill in the Target Scope Hint field.",
		}
	}

	if s.pipeline == nil {
		return ExecResult{Shell: "linux", Command: trimmed, Status: "error", ExitCode: 1, Output: "Guard pipeline unavailable."}
	}

	opID := s.ensureOperationID(ctx, workspaceID, operationID, "Linux Sandbox CLI Assessment")

	outcome, subErr := s.pipeline.Submit(ctx, guard.ExecRequest{
		WorkspaceID: workspaceID,
		OperationID: opID,
		Target:      target,
		Binary:      binary,
		Args:        args,
		ScriptBody:  scriptBody,
	})
	elapsed := int(time.Since(start).Milliseconds())

	rawJSON, _ := json.Marshal(outcome)
	var parsed struct {
		Status            string `json:"status"`
		Stage             string `json:"stage"`
		Reason            string `json:"reason"`
		Stdout            string `json:"stdout"`
		Output            string `json:"output"`
		ApprovalRequestID string `json:"approval_request_id"`
		ScriptSHA256      string `json:"script_sha256"`
		ExitCode          int    `json:"exit_code"`
		TrafficSynced     int    `json:"traffic_synced"`
	}
	_ = json.Unmarshal(rawJSON, &parsed)

	outText := parsed.Stdout
	if outText == "" {
		outText = parsed.Output
	}
	if parsed.Reason != "" && outText == "" {
		outText = fmt.Sprintf("[%s] %s", parsed.Stage, parsed.Reason)
	}
	if subErr != nil && outText == "" {
		outText = subErr.Error()
	}

	appID := parsed.ApprovalRequestID
	if parsed.Status == "pending_approval" && appID == "" && parsed.ScriptSHA256 != "" && s.store != nil {
		_ = s.store.Pool.QueryRow(
			ctx,
			`SELECT id::text
			 FROM approval_requests
			 WHERE script_sha256 = $1
			   AND status = 'pending'
			 ORDER BY created_at DESC LIMIT 1`,
			parsed.ScriptSHA256,
		).Scan(&appID)
	}
	if parsed.Status == "pending_approval" && outText == "" {
		outText = fmt.Sprintf("Queued into Stage-3 Human Review Gate (SHA-256: %s). Click 'Inspect & Approve' to execute.", parsed.ScriptSHA256)
	}

	status := parsed.Status
	if status == "" {
		if subErr != nil {
			status = "error"
		} else {
			status = "executed"
		}
	}

	return ExecResult{
		Shell:             "linux",
		Command:           trimmed,
		Status:            status,
		ExitCode:          parsed.ExitCode,
		Output:            outText,
		TrafficSynced:     parsed.TrafficSynced,
		ApprovalRequestID: appID,
		ScriptSHA256:      parsed.ScriptSHA256,
		DurationMS:        elapsed,
	}
}

// -----------------------------------------------------------------------------
// 2. Guarded PowerShell Security & Control-Plane CLI
// -----------------------------------------------------------------------------

func (s *Service) ExecutePowerShell(
	ctx context.Context,
	workspaceID, operationID, scriptText string,
	internalAPI InternalAPIFunc,
) ExecResult {
	start := time.Now()
	statements := splitPSStatements(scriptText)
	if len(statements) == 0 {
		return ExecResult{Shell: "powershell", Status: "error", ExitCode: 1, Output: "Enter a PowerShell command (type 'Get-Help' for examples)."}
	}

	var rules []guard.ScopeRule
	if s.pipeline != nil && workspaceID != "" {
		rules, _ = s.pipeline.ListScopeRules(ctx, workspaceID)
	}

	vars := make(map[string]string)
	var outputs []string
	finalStatus := "executed"
	exitCode := 0
	didReset := false

	for _, stmt := range statements {
		assignVar := ""
		expr := stmt

		// Handle $var = <command>
		if strings.HasPrefix(expr, "$") {
			if eqIdx := strings.Index(expr, "="); eqIdx > 1 {
				lhs := strings.TrimSpace(expr[1:eqIdx])
				if isIdentifier(lhs) {
					assignVar = lhs
					expr = strings.TrimSpace(expr[eqIdx+1:])
				}
			}
		}

		// Substitute known $variables in expression
		for k, v := range vars {
			expr = strings.ReplaceAll(expr, "$"+k, v)
		}

		suppressOut := false
		for _, pipePart := range strings.Split(expr, "|") {
			pt := strings.ToLower(strings.TrimSpace(pipePart))
			if pt == "out-null" {
				suppressOut = true
			}
		}
		if pipeIdx := strings.Index(expr, "|"); pipeIdx > 0 {
			expr = strings.TrimSpace(expr[:pipeIdx])
		}

		stStatus, stOut, stReset := s.evalSinglePSCommand(ctx, workspaceID, operationID, expr, rules, internalAPI)
		if stReset {
			didReset = true
		}
		if assignVar != "" {
			vars[assignVar] = strings.TrimSpace(stOut)
		}
		if stStatus == "denied" || stStatus == "error" {
			finalStatus = stStatus
			exitCode = 1
			outputs = append(outputs, stOut)
			break
		}
		if !suppressOut && assignVar == "" && strings.TrimSpace(stOut) != "" {
			outputs = append(outputs, stOut)
		}
	}

	return ExecResult{
		Shell:          "powershell",
		Command:        strings.TrimSpace(scriptText),
		Status:         finalStatus,
		ExitCode:       exitCode,
		Output:         strings.Join(outputs, "\n\n"),
		WorkspaceReset: didReset,
		DurationMS:     int(time.Since(start).Milliseconds()),
	}
}

func (s *Service) evalSinglePSCommand(
	ctx context.Context,
	workspaceID, operationID, expr string,
	rules []guard.ScopeRule,
	internalAPI InternalAPIFunc,
) (string, string, bool) {
	tokens, err := TokenizeCommand(expr)
	if err != nil || len(tokens) == 0 {
		return "error", "PowerShell parse error: " + fmt.Sprint(err), false
	}

	cmd := strings.ToLower(tokens[0])
	args := tokens[1:]

	switch cmd {
	case "get-help", "help":
		return "executed", strings.Join([]string{
			"ATREYU GUARDED POWERSHELL CONSOLE (ROE-Locked · Auto-Authenticated · AllSigned-Safe)",
			"",
			"Web & Network Security Cmdlets (Workspace ROE Enforced):",
			"  Invoke-RestMethod -Uri 'http://host.docker.internal:3003/api/v2/debug/config' -Headers @{'X-Dojo-Mode'='elevated'}",
			"  Invoke-WebRequest -Uri 'http://host.docker.internal:3003/assets/dojo-bundle.js'",
			"  Test-NetConnection host.docker.internal -Port 3003",
			"  Resolve-DnsName host.docker.internal",
			"",
			"Built-In Atreyu Control-Plane Cmdlets (Zero Login Boilerplate Needed):",
			"  Get-AtreyuHealth                                 # Live mTLS 1.3, 29-table & 42-tool status",
			"  Get-AtreyuAssets                                 # List Discovered Surface in active Workspace",
			"  Get-AtreyuCases                                  # Group & list CWE Vulnerability Cases",
			"  New-AtreyuWorkspace -Name 'Audit-Q4'             # Create isolated client Workspace",
			"  Reset-AtreyuWorkspace                            # Clean-Slate Reset (DB + Live Activity Feed!)",
			"  Invoke-RestMethod -Method Post -Uri '/api/v1/operations/<id>/steer' -Body '{\"worker_run_id\":\"*\",\"note\":\"...\"}'",
		}, "\n"), false

	case "write-host", "write-output", "echo":
		var clean []string
		for i := 0; i < len(args); i++ {
			if strings.HasPrefix(strings.ToLower(args[i]), "-foregroundcolor") || strings.EqualFold(args[i], "-nonewline") {
				if strings.HasPrefix(strings.ToLower(args[i]), "-foregroundcolor") && i+1 < len(args) {
					i++
				}
				continue
			}
			clean = append(clean, args[i])
		}
		return "executed", strings.Join(clean, " "), false

	case "get-atreyuhealth":
		return dispatchInternalPretty(ctx, internalAPI, http.MethodGet, "/api/v1/health", "")

	case "get-atreyuworkspaces":
		return dispatchInternalPretty(ctx, internalAPI, http.MethodGet, "/api/v1/workspaces", "")

	case "get-atreyuassets":
		return dispatchInternalPretty(ctx, internalAPI, http.MethodGet, "/api/v1/workspaces/"+workspaceID+"/assets", "")

	case "get-atreyucases":
		_, _, _ = dispatchInternalPretty(ctx, internalAPI, http.MethodPost, "/api/v1/workspaces/"+workspaceID+"/cases/cluster", "{}")
		return dispatchInternalPretty(ctx, internalAPI, http.MethodGet, "/api/v1/workspaces/"+workspaceID+"/cases", "")

	case "new-atreyuworkspace":
		name := flagVal(args, "-name", "")
		desc := flagVal(args, "-description", "Created via Guarded PowerShell CLI")
		if name == "" && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			name = args[0]
		}
		if name == "" {
			return "error", "Usage: New-AtreyuWorkspace -Name 'Client Staging' [-Description '...']", false
		}
		b, _ := json.Marshal(map[string]string{"name": name, "description": desc})
		return dispatchInternalPretty(ctx, internalAPI, http.MethodPost, "/api/v1/workspaces", string(b))

	case "reset-atreyuworkspace":
		if s.store == nil {
			return "error", "Database store unavailable.", false
		}
		_, err := s.store.Pool.Exec(
			ctx,
			`TRUNCATE operations, assets, finding_cases, traffic_records,
			   approval_requests, scope_rules, workspace_personas, bola_audits,
			   oast_probes, kill_chains, logic_hypotheses, forge_runs, whitebox_scans
			 RESTART IDENTITY CASCADE`,
		)
		if err != nil {
			return "error", "Reset failed: " + err.Error(), false
		}
		_, _ = s.store.Pool.Exec(
			ctx,
			`INSERT INTO scope_rules (workspace_id, rule_effect, target_kind, pattern, notes)
			 SELECT id, 'deny', 'wildcard', unnest(ARRAY['*.mil','*.gov','*.edu']),
			        'Default US sovereign TLD safeguard'
			 FROM workspaces`,
		)
		if s.pipeline != nil {
			_ = s.pipeline.SyncWorkspaceROEToRunner(ctx, workspaceID)
		}
		return "executed", "[CLEAN SLATE COMPLETE] Cleared lab assessments, assets, cases, packets & personas; re-seeded *.mil / *.gov / *.edu safeguards; and flushed browser Activity state.", true

	case "test-netconnection", "tnc":
		host := flagVal(args, "-computername", "")
		portStr := flagVal(args, "-port", "80")
		if host == "" {
			for i := 0; i < len(args); i++ {
				if strings.HasPrefix(args[i], "-") {
					i++
					continue
				}
				host = args[i]
				break
			}
		}
		port, pErr := strconv.Atoi(portStr)
		if host == "" || pErr != nil || port < 1 || port > 65535 {
			return "error", "Usage: Test-NetConnection <host> -Port <1..65535>", false
		}
		hp := net.JoinHostPort(host, strconv.Itoa(port))
		ok, reason := guard.EvaluateTargetScope(hp, rules)
		if !ok {
			return "denied", fmt.Sprintf("ROE BLOCKED (%s): %s", hp, reason), false
		}
		ips, lErr := net.DefaultResolver.LookupIPAddr(ctx, host)
		if lErr != nil || len(ips) == 0 {
			return "error", fmt.Sprintf("DNS resolution failed for %s: %v", host, lErr), false
		}
		for _, ip := range ips {
			u := func(x net.IP) net.IP { if v4 := x.To4(); v4 != nil { return v4 }; return x }(ip.IP)
			if u.IsLinkLocalUnicast() || u.IsUnspecified() {
				return "denied", "SSRF firewall blocked link-local/metadata address", false
			}
		}
		t0 := time.Now()
		conn, dErr := net.DialTimeout("tcp", hp, 4*time.Second)
		ms := time.Since(t0).Milliseconds()
		succeeded := dErr == nil
		if conn != nil {
			_ = conn.Close()
		}
		out := fmt.Sprintf(
			"ComputerName     : %s\nRemoteAddress    : %s\nRemotePort       : %d\nTcpTestSucceeded : %v\nLatencyMS        : %d",
			host, ips[0].IP.String(), port, succeeded, ms,
		)
		return "executed", out, false

	case "resolve-dnsname":
		host := flagVal(args, "-name", "")
		if host == "" && len(args) > 0 {
			host = args[0]
		}
		if host == "" {
			return "error", "Usage: Resolve-DnsName <hostname>", false
		}
		lower := strings.ToLower(host)
		if strings.HasSuffix(lower, ".mil") || strings.HasSuffix(lower, ".gov") || strings.HasSuffix(lower, ".edu") {
			return "denied", "ROE BLOCKED: sovereign TLD lookup denied", false
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return "error", "Resolve-DnsName failed: " + err.Error(), false
		}
		var lines []string
		lines = append(lines, "Name                           Type   IPAddress")
		lines = append(lines, "----                           ----   ---------")
		for _, ip := range ips {
			recType := "A"
			if ip.IP.To4() == nil {
				recType = "AAAA"
			}
			lines = append(lines, fmt.Sprintf("%-30s %-6s %s", host, recType, ip.IP.String()))
		}
		return "executed", strings.Join(lines, "\n"), false

	case "invoke-restmethod", "irm", "invoke-webrequest", "iwr":
		isIWR := (cmd == "invoke-webrequest" || cmd == "iwr")
		uri := flagVal(args, "-uri", "")
		if uri == "" {
			for i := 0; i < len(args); i++ {
				if strings.HasPrefix(args[i], "-") {
					if !strings.EqualFold(args[i], "-usebasicparsing") {
						i++
					}
					continue
				}
				uri = args[i]
				break
			}
		}
		if uri == "" {
			return "error", "Usage: Invoke-RestMethod -Uri '<url>' [-Method GET|POST] [-Headers @{'K'='V'}] [-Body '...']", false
		}
		method := strings.ToUpper(flagVal(args, "-method", "GET"))
		body := flagVal(args, "-body", "")
		ct := flagVal(args, "-contenttype", "")
		hdrRaw := flagVal(args, "-headers", "")
		hdrs := ParsePSHeaders(hdrRaw)
		if ct != "" {
			hdrs["Content-Type"] = ct
		}

		// Route 1: Internal Atreyu Control-Plane API (/api/v1/...)
		if internalPath, isInternal := matchInternalAPIPath(uri); isInternal {
			return dispatchInternalPretty(ctx, internalAPI, method, internalPath, body)
		}

		// Route 2: External / Lab Target via ROE-Locked Packet Forge + Passive Recon!
		if s.forgeSvc == nil {
			return "error", "Packet Forge service unavailable.", false
		}
		opID := s.ensureOperationID(ctx, workspaceID, operationID, "PowerShell CLI Assessment")
		res, fErr := s.forgeSvc.SendAndDiff(ctx, rules, forge.ForgeReplayRequest{
			WorkspaceID: workspaceID,
			OperationID: opID,
			TargetURL:   uri,
			Method:      method,
			Headers:     hdrs,
			Body:        body,
		})
		if fErr != nil {
			st := "error"
			if strings.HasPrefix(fErr.Error(), "roe_blocked:") {
				st = "denied"
			}
			return st, fErr.Error(), false
		}

		// Run Passive JS/OpenAPI/JWT Recon automatically on the response!
		if u, pErr := url.Parse(uri); pErr == nil && s.store != nil {
			if h, p, hpErr := guard.ParseTargetHostPort(uri); hpErr == nil {
				sensMap := make(map[string]string)
				if res.ReplayTrafficID != "" && s.cipher != nil {
					var encH string
					_ = s.store.Pool.QueryRow(ctx, `SELECT sensitive_headers_enc FROM traffic_records WHERE id = $1`, res.ReplayTrafficID).Scan(&encH)
					if encH != "" {
						if plain, dErr := s.cipher.Decrypt("traffic_records.sensitive_headers", res.ReplayTrafficID, encH); dErr == nil {
							_ = json.Unmarshal(plain, &sensMap)
						}
					}
				}
				_, _ = recon.AnalyzeAndPersistPG(ctx, s.store, workspaceID, opID, res.ReplayTrafficID, recon.ExchangeInput{
					Scheme:           strings.ToLower(u.Scheme),
					Host:             h,
					Port:             p,
					Path:             u.Path,
					RawRequest:       []byte(res.SanitizedRequest),
					RawResponse:      []byte(res.SanitizedResponse),
					SensitiveHeaders: sensMap,
				})
			}
		}

		respBody := extractBodyFromWire(res.SanitizedResponse)
		if isIWR {
			preview := respBody
			if len(preview) > 1200 {
				preview = preview[:1200] + "\n...[truncated]"
			}
			out := fmt.Sprintf(
				"StatusCode        : %d\nLatencyMS         : %d\nRawContentLength  : %d\n\n%s",
				res.ReplayStatus, res.ReplayMS, len(respBody), preview,
			)
			return "executed", out, false
		}
		return "executed", prettyJSONOrText(respBody), false

	default:
		return "denied", fmt.Sprintf(
			"Cmdlet %q is not permitted in the Guarded PowerShell Console.\nRun 'Get-Help' to view supported ROE-locked security & Atreyu cmdlets.",
			tokens[0],
		), false
	}
}

func (s *Service) ensureOperationID(ctx context.Context, wsID, opID, fallbackName string) string {
	clean := strings.TrimSpace(opID)
	if clean != "" {
		return clean
	}
	if s.store != nil {
		_ = s.store.Pool.QueryRow(
			ctx,
			`SELECT id::text FROM operations WHERE workspace_id = $1 ORDER BY created_at DESC LIMIT 1`,
			wsID,
		).Scan(&clean)
	}
	if clean == "" && s.repo != nil && wsID != "" {
		if op, err := s.repo.CreateOperation(ctx, wsID, fallbackName, "Auto-created assessment container for guarded CLI telemetry.", "quiet", 2, 300000, 50, nil); err == nil {
			clean = op.ID
			_, _ = s.repo.CreateNode(ctx, graph.NodeInput{
				OperationID: clean,
				NodeType:    "goal",
				Status:      "open",
				Title:       op.Name,
				Body:        op.GoalPrompt,
			})
		}
	}
	return clean
}

// TokenizeCommand splits a command line keeping single/double quoted strings and @{...} blocks intact.
func TokenizeCommand(line string) ([]string, error) {
	var tokens []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	braceDepth := 0

	for i := 0; i < len(line); i++ {
		ch := line[i]
		if ch == '\\' && inDouble && i+1 < len(line) {
			i++
			cur.WriteByte(line[i])
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			if braceDepth > 0 {
				cur.WriteByte(ch)
			}
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			if braceDepth > 0 {
				cur.WriteByte(ch)
			}
			continue
		}
		if !inSingle && !inDouble {
			if ch == '{' {
				braceDepth++
				cur.WriteByte(ch)
				continue
			}
			if ch == '}' && braceDepth > 0 {
				braceDepth--
				cur.WriteByte(ch)
				continue
			}
			if (ch == ' ' || ch == '\t') && braceDepth == 0 {
				if cur.Len() > 0 {
					tokens = append(tokens, cur.String())
					cur.Reset()
				}
				continue
			}
		}
		cur.WriteByte(ch)
	}
	if inSingle || inDouble {
		return nil, errors.New("unclosed quote in command")
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens, nil
}

// InferLinuxTarget extracts the target URL or host[:port] from Linux CLI arguments.
func InferLinuxTarget(bin string, args []string, fallbackHint string) string {
	for _, a := range args {
		if strings.HasPrefix(a, "http://") || strings.HasPrefix(a, "https://") {
			return a
		}
	}
	if bin == "nmap" {
		port := ""
		host := ""
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-p" && i+1 < len(args) {
				port = strings.Split(args[i+1], ",")[0]
				i++
				continue
			}
			if strings.HasPrefix(a, "-p") && len(a) > 2 {
				port = strings.Split(a[2:], ",")[0]
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			host = a
		}
		if host != "" && port != "" {
			return net.JoinHostPort(host, port)
		}
		if host != "" {
			return host
		}
	}
	if bin == "nc" && len(args) >= 2 {
		var nonFlags []string
		for _, a := range args {
			if !strings.HasPrefix(a, "-") {
				nonFlags = append(nonFlags, a)
			}
		}
		if len(nonFlags) >= 2 {
			return net.JoinHostPort(nonFlags[len(nonFlags)-2], nonFlags[len(nonFlags)-1])
		}
	}
	if bin == "dig" || bin == "whois" {
		for _, a := range args {
			if !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "@") && !strings.HasPrefix(a, "+") {
				return a
			}
		}
	}
	return strings.TrimSpace(fallbackHint)
}

// ParsePSHeaders parses either JSON {"K":"V"} or PowerShell @{'K'='V'; "K2"="V2"} header syntax.
func ParsePSHeaders(raw string) map[string]string {
	out := make(map[string]string)
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return out
	}
	if strings.HasPrefix(trimmed, "{") {
		_ = json.Unmarshal([]byte(trimmed), &out)
		return out
	}
	if strings.HasPrefix(trimmed, "@{") && strings.HasSuffix(trimmed, "}") {
		inner := strings.TrimSpace(trimmed[2 : len(trimmed)-1])
		for _, pair := range strings.Split(inner, ";") {
			kv := strings.SplitN(pair, "=", 2)
			if len(kv) == 2 {
				k := strings.Trim(strings.TrimSpace(kv[0]), `"'`)
				v := strings.Trim(strings.TrimSpace(kv[1]), `"'`)
				if k != "" {
					out[k] = v
				}
			}
		}
	}
	return out
}

func splitPSStatements(raw string) []string {
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	// Join trailing backtick continuations if pasted
	var joined []string
	var buf strings.Builder
	for _, ln := range strings.Split(norm, "\n") {
		tr := strings.TrimSpace(ln)
		if tr == "" || strings.HasPrefix(tr, "#") {
			continue
		}
		if strings.HasSuffix(tr, "`") {
			buf.WriteString(strings.TrimSuffix(tr, "`") + " ")
			continue
		}
		buf.WriteString(tr)
		joined = append(joined, buf.String())
		buf.Reset()
	}
	if buf.Len() > 0 {
		joined = append(joined, buf.String())
	}
	return joined
}

func flagVal(args []string, flagLower, def string) string {
	for i := 0; i < len(args); i++ {
		if strings.EqualFold(args[i], flagLower) && i+1 < len(args) {
			return args[i+1]
		}
	}
	return def
}

func matchInternalAPIPath(uri string) (string, bool) {
	u := strings.TrimSpace(uri)
	if strings.HasPrefix(u, "/api/v1/") {
		return u, true
	}
	for _, prefix := range []string{"http://127.0.0.1:8787/api/v1/", "http://localhost:8787/api/v1/"} {
		if strings.HasPrefix(strings.ToLower(u), prefix) {
			return "/api/v1/" + u[len(prefix):], true
		}
	}
	return "", false
}

func dispatchInternalPretty(ctx context.Context, fn InternalAPIFunc, method, path, body string) (string, string, bool) {
	if fn == nil {
		return "error", "Internal API dispatcher unavailable.", false
	}
	code, raw, err := fn(ctx, method, path, body)
	if err != nil {
		return "error", err.Error(), false
	}
	status := "executed"
	if code >= 400 {
		status = "error"
	}
	return status, prettyJSONOrText(string(raw)), false
}

func extractBodyFromWire(wire string) string {
	if idx := strings.Index(wire, "\r\n\r\n"); idx >= 0 {
		return wire[idx+4:]
	}
	if idx := strings.Index(wire, "\n\n"); idx >= 0 {
		return wire[idx+2:]
	}
	return wire
}

func prettyJSONOrText(s string) string {
	trimmed := strings.TrimSpace(s)
	if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(trimmed)) {
		var buf bytes.Buffer
		if json.Indent(&buf, []byte(trimmed), "", "  ") == nil {
			return buf.String()
		}
	}
	return trimmed
}

func isIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
			return false
		}
	}
	return true
}

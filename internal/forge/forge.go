// Package forge implements Phase 12's ROE-Locked HTTP Packet Forge (Repeater &
// Line-by-Line Response Differ), Stage-3 Gated Concurrency Consistency Verifier,
// and Secret-Scrubbed Developer Regression Script Exporter.
package forge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"atreyu/internal/cases"
	"atreyu/internal/crypto"
	"atreyu/internal/db"
	"atreyu/internal/graph"
	"atreyu/internal/guard"
	"atreyu/internal/llm"
)

const (
	forgeHeaderEncPurpose = "traffic_records.sensitive_headers"
	maxForgeBodyBytes     = 256 * 1024
	maxDiffLines          = 200
)

var (
	allowedForgeMethods = map[string]bool{
		"GET":     true,
		"HEAD":    true,
		"POST":    true,
		"PUT":     true,
		"PATCH":   true,
		"OPTIONS": true,
	}
	sensitiveForgeHeaders = map[string]bool{
		"authorization":       true,
		"proxy-authorization": true,
		"cookie":              true,
		"set-cookie":          true,
		"x-api-key":           true,
		"x-csrf-token":        true,
	}
)

type DiffLine struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

type ForgeReplayRequest struct {
	WorkspaceID       string            `json:"workspace_id"`
	OperationID       string            `json:"operation_id,omitempty"`
	BaselineTrafficID string            `json:"baseline_traffic_id,omitempty"`
	BaselineStatus    int               `json:"baseline_status,omitempty"`
	BaselineBody      string            `json:"baseline_body,omitempty"`
	TargetURL         string            `json:"target_url"`
	Method            string            `json:"method"`
	Headers           map[string]string `json:"headers,omitempty"`
	Body              string            `json:"body,omitempty"`
}

type ForgeReplayResult struct {
	ForgeRunID        string     `json:"forge_run_id,omitempty"`
	ReplayTrafficID   string     `json:"replay_traffic_id,omitempty"`
	TargetURL         string     `json:"target_url"`
	Method            string     `json:"method"`
	BaselineStatus    int        `json:"baseline_status"`
	ReplayStatus      int        `json:"replay_status"`
	StatusChanged     bool       `json:"status_changed"`
	BaselineMS        int        `json:"baseline_ms"`
	ReplayMS          int        `json:"replay_ms"`
	ByteDelta         int        `json:"byte_delta"`
	SanitizedRequest  string     `json:"sanitized_request"`
	SanitizedResponse string     `json:"sanitized_response"`
	DiffLines         []DiffLine `json:"diff_lines"`
}

type ConcurrencyCheckRequest struct {
	WorkspaceID string            `json:"workspace_id"`
	OperationID string            `json:"operation_id"`
	TargetURL   string            `json:"target_url"`
	Method      string            `json:"method"`
	Headers     map[string]string `json:"headers,omitempty"`
	Body        string            `json:"body,omitempty"`
	Count       int               `json:"count"`
}

type ConcurrencyGateStatus struct {
	Status            string `json:"status"`
	ApprovalRequestID string `json:"approval_request_id"`
	SpecSHA256        string `json:"spec_sha256"`
	ClampedCount      int    `json:"clamped_count"`
}

type ConcurrencyCheckResult struct {
	TargetURL                 string         `json:"target_url"`
	Method                    string         `json:"method"`
	BurstCount                int            `json:"burst_count"`
	StatusHistogram           map[string]int `json:"status_histogram"`
	Success2xxCount           int            `json:"success_2xx_count"`
	UniqueResponseHashes      int            `json:"unique_response_hashes"`
	WindowSpanMS              int            `json:"window_span_ms"`
	InconsistentStateDetected bool           `json:"inconsistent_state_detected"`
}

type Service struct {
	store  *db.Store
	cipher *crypto.EnvelopeCipher
	repo   graph.Repository
	cases  *cases.Service
}

func NewService(store *db.Store, cipher *crypto.EnvelopeCipher, repo graph.Repository, casesSvc *cases.Service) *Service {
	return &Service{
		store:  store,
		cipher: cipher,
		repo:   repo,
		cases:  casesSvc,
	}
}

func (s *Service) SendAndDiff(
	ctx context.Context,
	rules []guard.ScopeRule,
	req ForgeReplayRequest,
) (ForgeReplayResult, error) {
	allowed, reason := guard.EvaluateTargetScope(req.TargetURL, rules)
	if !allowed {
		return ForgeReplayResult{}, fmt.Errorf("roe_blocked: %s", reason)
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	if !allowedForgeMethods[method] {
		return ForgeReplayResult{}, errors.New("forge: destructive HTTP DELETE or unsupported verb is blocked")
	}

	parsedURL, err := url.Parse(strings.TrimSpace(req.TargetURL))
	if err != nil || parsedURL.Hostname() == "" {
		return ForgeReplayResult{}, errors.New("forge: invalid target_url")
	}
	scheme := strings.ToLower(parsedURL.Scheme)
	host, port, err := guard.ParseTargetHostPort(req.TargetURL)
	if err != nil {
		return ForgeReplayResult{}, err
	}

	baseStatus := req.BaselineStatus
	baseMS := 0
	baseBody := req.BaselineBody

	if s.store != nil && strings.TrimSpace(req.BaselineTrafficID) != "" {
		var rawBaseResp []byte
		var dbStatus *int
		err := s.store.Pool.QueryRow(
			ctx,
			`SELECT t.status_code, t.duration_ms, COALESCE(eb.content_bytes, ''::bytea)
			 FROM traffic_records t
			 LEFT JOIN evidence_blobs eb ON eb.sha256_hex = t.resp_blob_sha256
			 WHERE t.id = $1
			   AND t.workspace_id = $2`,
			req.BaselineTrafficID,
			req.WorkspaceID,
		).Scan(&dbStatus, &baseMS, &rawBaseResp)
		if err == nil {
			if dbStatus != nil {
				baseStatus = *dbStatus
			}
			baseBody = splitWireBody(string(rawBaseResp))
		}
	}

	client, err := llm.NewHardenedHTTPClient(req.TargetURL, true, 20*time.Second)
	if err != nil {
		return ForgeReplayResult{}, err
	}
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	var bodyReader io.Reader
	if req.Body != "" {
		bodyReader = strings.NewReader(req.Body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, req.TargetURL, bodyReader)
	if err != nil {
		return ForgeReplayResult{}, err
	}
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}

	start := time.Now()
	resp, err := client.Do(httpReq)
	if err != nil {
		return ForgeReplayResult{}, fmt.Errorf("forge transport error: %w", err)
	}
	defer resp.Body.Close()

	respBodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxForgeBodyBytes))
	replayMS := int(time.Since(start).Milliseconds())
	replayBodyStr := string(respBodyBytes)

	pathAndQuery := parsedURL.Path
	if pathAndQuery == "" {
		pathAndQuery = "/"
	}
	if parsedURL.RawQuery != "" {
		pathAndQuery += "?" + parsedURL.RawQuery
	}

	sensitive := make(map[string]string)
	reqWire := buildSanitizedReqWire(method, pathAndQuery, net.JoinHostPort(host, strconv.Itoa(port)), req.Headers, req.Body, sensitive)
	respWire := buildSanitizedRespWire(resp.StatusCode, resp.Header, replayBodyStr, sensitive)

	diffLines := ComputeLineDiff(baseBody, replayBodyStr)
	byteDelta := len(replayBodyStr) - len(baseBody)

	out := ForgeReplayResult{
		TargetURL:         req.TargetURL,
		Method:            method,
		BaselineStatus:    baseStatus,
		ReplayStatus:      resp.StatusCode,
		StatusChanged:     baseStatus > 0 && baseStatus != resp.StatusCode,
		BaselineMS:        baseMS,
		ReplayMS:          replayMS,
		ByteDelta:         byteDelta,
		SanitizedRequest:  reqWire,
		SanitizedResponse: respWire,
		DiffLines:         diffLines,
	}

	if s.store != nil && req.WorkspaceID != "" {
		reqSHA := storeBlob(ctx, s.store, "application/http-request", []byte(reqWire))
		respSHA := storeBlob(ctx, s.store, "application/http-response", []byte(respWire))

		opID := strings.TrimSpace(req.OperationID)
		if opID == "" {
			_ = s.store.Pool.QueryRow(
				ctx,
				`SELECT id::text
				 FROM operations
				 WHERE workspace_id = $1
				 ORDER BY created_at DESC LIMIT 1`,
				req.WorkspaceID,
			).Scan(&opID)
		}
		var opPtr *string
		if opID != "" {
			opPtr = &opID
		}

		var replayTrafficID string
		_ = s.store.Pool.QueryRow(
			ctx,
			`INSERT INTO traffic_records (
			     workspace_id, operation_id, capture_source, scheme, host, port,
			     method, path_and_query, status_code, duration_ms, req_blob_sha256, resp_blob_sha256
			 ) VALUES (
			     $1,
			     $2,
			     'http_tool',
			     $3,
			     $4,
			     $5,
			     $6,
			     $7,
			     $8,
			     $9,
			     $10,
			     $11
			 ) RETURNING id::text`,
			req.WorkspaceID,
			opPtr,
			scheme,
			host,
			port,
			method,
			pathAndQuery,
			resp.StatusCode,
			replayMS,
			reqSHA,
			respSHA,
		).Scan(&replayTrafficID)

		if replayTrafficID != "" && len(sensitive) > 0 && s.cipher != nil {
			rawSens, _ := json.Marshal(sensitive)
			if enc, eErr := s.cipher.Encrypt(forgeHeaderEncPurpose, replayTrafficID, rawSens); eErr == nil {
				_, _ = s.store.Pool.Exec(
					ctx,
					`UPDATE traffic_records
					 SET sensitive_headers_enc = $2
					 WHERE id = $1`,
					replayTrafficID,
					enc,
				)
			}
		}
		out.ReplayTrafficID = replayTrafficID

		if s.repo != nil {
			portCopy := port
			pathClean := parsedURL.Path
			if pathClean == "" {
				pathClean = "/"
			}
			canonEp := fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(host, strconv.Itoa(port)), pathClean)
			_, _ = s.repo.UpsertAssets(ctx, req.WorkspaceID, []graph.AssetInput{{
				AssetType:      "endpoint",
				CanonicalValue: canonEp,
				Host:           host,
				Port:           &portCopy,
			}})
		}

		var basePtr, repPtr *string
		if strings.TrimSpace(req.BaselineTrafficID) != "" {
			basePtr = &req.BaselineTrafficID
		}
		if replayTrafficID != "" {
			repPtr = &replayTrafficID
		}
		diffJSON, _ := json.Marshal(diffLines)
		_ = s.store.Pool.QueryRow(
			ctx,
			`INSERT INTO forge_runs (
			     workspace_id, operation_id, baseline_traffic_id, replay_traffic_id,
			     target_url, method, baseline_status, replay_status,
			     baseline_ms, replay_ms, byte_delta, diff_lines_json
			 ) VALUES (
			     $1,
			     $2,
			     $3,
			     $4,
			     $5,
			     $6,
			     $7,
			     $8,
			     $9,
			     $10,
			     $11,
			     $12::jsonb
			 ) RETURNING id::text`,
			req.WorkspaceID,
			opPtr,
			basePtr,
			repPtr,
			req.TargetURL,
			method,
			baseStatus,
			resp.StatusCode,
			baseMS,
			replayMS,
			byteDelta,
			string(diffJSON),
		).Scan(&out.ForgeRunID)
	}

	return out, nil
}

func (s *Service) PromoteRunToFinding(
	ctx context.Context,
	workspaceID, forgeRunID, title, severity, notes string,
) (graph.FindingRecord, error) {
	if s.store == nil || s.repo == nil {
		return graph.FindingRecord{}, errors.New("forge: store and repository required")
	}

	var opID, replayTrafficID, targetURL, method string
	var baseStatus, repStatus, byteDelta int
	err := s.store.Pool.QueryRow(
		ctx,
		`SELECT COALESCE(operation_id::text, ''), COALESCE(replay_traffic_id::text, ''),
		        target_url, method, baseline_status, replay_status, byte_delta
		 FROM forge_runs
		 WHERE id = $1
		   AND workspace_id = $2`,
		forgeRunID,
		workspaceID,
	).Scan(&opID, &replayTrafficID, &targetURL, &method, &baseStatus, &repStatus, &byteDelta)
	if err != nil {
		return graph.FindingRecord{}, errors.New("forge run not found in workspace")
	}

	if opID == "" {
		_ = s.store.Pool.QueryRow(
			ctx,
			`SELECT id::text
			 FROM operations
			 WHERE workspace_id = $1
			 ORDER BY created_at DESC LIMIT 1`,
			workspaceID,
		).Scan(&opID)
	}
	if opID == "" {
		_ = s.store.Pool.QueryRow(
			ctx,
			`INSERT INTO operations (
			     workspace_id, name, goal_prompt, status, noise_profile,
			     max_workers, budget_tokens_max, budget_turns_max
			 ) VALUES (
			     $1,
			     'Ad-Hoc Forge Assessment',
			     'Auto-created for Packet Forge Finding Promotion',
			     'pending',
			     'quiet',
			     2,
			     300000,
			     50
			 ) RETURNING id::text`,
			workspaceID,
		).Scan(&opID)
	}
	if opID == "" {
		return graph.FindingRecord{}, errors.New("create an Assessment in this Workspace before promoting a Finding")
	}

	sev := strings.ToLower(strings.TrimSpace(severity))
	if sev == "" {
		sev = "high"
	}
	cleanTitle := strings.TrimSpace(title)
	if cleanTitle == "" {
		cleanTitle = fmt.Sprintf("Packet Forge Verified Differential Anomaly on %s %s", method, targetURL)
	}

	proof := fmt.Sprintf(
		"Packet Forge replay on `%s %s` returned HTTP `%d` (baseline `%d`, byte delta `%+d`).\n\n%s",
		method, targetURL, repStatus, baseStatus, byteDelta, llm.ScrubString(notes),
	)

	return s.repo.ReportFinding(ctx, graph.FindingInput{
		WorkspaceID:     workspaceID,
		OperationID:     opID,
		TrafficRecordID: replayTrafficID,
		Title:           cleanTitle,
		Severity:        sev,
		ProofMarkdown:   proof,
	})
}

func (s *Service) ListForgeRuns(ctx context.Context, wsID string) ([]map[string]any, error) {
	if s.store == nil {
		return nil, nil
	}
	rows, err := s.store.Pool.Query(
		ctx,
		`SELECT id::text, target_url, method, baseline_status, replay_status,
		        replay_ms, byte_delta, COALESCE(replay_traffic_id::text, ''), created_at
		 FROM forge_runs
		 WHERE workspace_id = $1
		 ORDER BY created_at DESC LIMIT 50`,
		wsID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []map[string]any
	for rows.Next() {
		var id, u, m, trID string
		var bs, rs, ms, bd int
		var ts time.Time
		if rows.Scan(&id, &u, &m, &bs, &rs, &ms, &bd, &trID, &ts) == nil {
			out = append(out, map[string]any{
				"id":                id,
				"target_url":        u,
				"method":            m,
				"baseline_status":   bs,
				"replay_status":     rs,
				"replay_ms":         ms,
				"byte_delta":        bd,
				"replay_traffic_id": trID,
				"created_at":        ts.UTC().Format(time.RFC3339),
			})
		}
	}
	return out, rows.Err()
}

func (s *Service) QueueConcurrencyVerify(
	ctx context.Context,
	rules []guard.ScopeRule,
	req ConcurrencyCheckRequest,
) (ConcurrencyGateStatus, error) {
	if s.store == nil {
		return ConcurrencyGateStatus{}, errors.New("database store required")
	}
	allowed, reason := guard.EvaluateTargetScope(req.TargetURL, rules)
	if !allowed {
		return ConcurrencyGateStatus{}, fmt.Errorf("roe_blocked: %s", reason)
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodPost
	}
	if !allowedForgeMethods[method] {
		return ConcurrencyGateStatus{}, errors.New("unsupported HTTP method")
	}
	req.Method = method
	req.Count = clampBurstCount(req.Count)

	opID := strings.TrimSpace(req.OperationID)
	if opID == "" {
		_ = s.store.Pool.QueryRow(
			ctx,
			`SELECT id::text
			 FROM operations
			 WHERE workspace_id = $1
			 ORDER BY created_at DESC LIMIT 1`,
			req.WorkspaceID,
		).Scan(&opID)
	}
	if opID == "" {
		_ = s.store.Pool.QueryRow(
			ctx,
			`INSERT INTO operations (
			     workspace_id, name, goal_prompt, status, noise_profile,
			     max_workers, budget_tokens_max, budget_turns_max
			 ) VALUES (
			     $1,
			     'Ad-Hoc Forge Assessment',
			     'Auto-created for Stage-3 Review Gate',
			     'pending',
			     'quiet',
			     2,
			     300000,
			     50
			 ) RETURNING id::text`,
			req.WorkspaceID,
		).Scan(&opID)
	}
	if opID == "" {
		return ConcurrencyGateStatus{}, errors.New("operation_id required to queue Stage-3 approval")
	}
	req.OperationID = opID

	specBytes, err := json.Marshal(req)
	if err != nil {
		return ConcurrencyGateStatus{}, err
	}
	specSHA := storeBlob(ctx, s.store, "application/vnd.atreyu.concurrency+json", specBytes)
	preview := fmt.Sprintf("forge_concurrency_check (%dx %s %s)", req.Count, method, req.TargetURL)

	var appID string
	err = s.store.Pool.QueryRow(
		ctx,
		`INSERT INTO approval_requests (
		     operation_id, tool_name, command_preview, script_sha256,
		     judge_verdict_json, status
		 ) VALUES (
		     $1,
		     'forge_concurrency_check',
		     $2,
		     $3,
		     '{"verdict":"ESCALATE","reason":"Concurrency consistency check requires Stage-3 Human Review"}'::jsonb,
		     'pending'
		 ) RETURNING id::text`,
		opID,
		preview,
		specSHA,
	).Scan(&appID)
	if err != nil {
		return ConcurrencyGateStatus{}, err
	}

	return ConcurrencyGateStatus{
		Status:            "pending_approval",
		ApprovalRequestID: appID,
		SpecSHA256:        specSHA,
		ClampedCount:      req.Count,
	}, nil
}

func (s *Service) ExecuteApprovedConcurrencyCheck(
	ctx context.Context,
	rules []guard.ScopeRule,
	approvalID, actorUserID string,
) (ConcurrencyCheckResult, error) {
	if s.store == nil {
		return ConcurrencyCheckResult{}, errors.New("database store required")
	}

	var specSHA string
	var rawSpec []byte
	err := s.store.Pool.QueryRow(
		ctx,
		`UPDATE approval_requests ar
		 SET status = 'approved',
		     decided_by_user_id = $2,
		     decision_reason = 'Approved Packet Forge concurrency consistency check',
		     decided_at = NOW()
		 FROM evidence_blobs eb
		 WHERE ar.id = $1
		   AND ar.tool_name = 'forge_concurrency_check'
		   AND ar.status IN ('pending', 'approved')
		   AND eb.sha256_hex = ar.script_sha256
		 RETURNING ar.script_sha256, eb.content_bytes`,
		approvalID,
		actorUserID,
	).Scan(&specSHA, &rawSpec)
	if err != nil {
		return ConcurrencyCheckResult{}, errors.New("pending concurrency approval ticket not found")
	}

	sum := sha256.Sum256(rawSpec)
	if hex.EncodeToString(sum[:]) != specSHA {
		return ConcurrencyCheckResult{}, errors.New("SHA-256 integrity mismatch on concurrency spec")
	}

	var spec ConcurrencyCheckRequest
	if err := json.Unmarshal(rawSpec, &spec); err != nil {
		return ConcurrencyCheckResult{}, err
	}

	allowed, reason := guard.EvaluateTargetScope(spec.TargetURL, rules)
	if !allowed {
		return ConcurrencyCheckResult{}, fmt.Errorf("roe_blocked: %s", reason)
	}

	return RunBarrierConsistencyBurst(ctx, spec)
}

func RunBarrierConsistencyBurst(ctx context.Context, spec ConcurrencyCheckRequest) (ConcurrencyCheckResult, error) {
	count := clampBurstCount(spec.Count)
	client, err := llm.NewHardenedHTTPClient(spec.TargetURL, true, 15*time.Second)
	if err != nil {
		return ConcurrencyCheckResult{}, err
	}
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	var readyWG sync.WaitGroup
	var doneWG sync.WaitGroup
	releaseCh := make(chan struct{})

	var mu sync.Mutex
	hist := make(map[string]int)
	bodyHashes := make(map[string]bool)
	success2xx := 0

	readyWG.Add(count)
	doneWG.Add(count)

	for i := 0; i < count; i++ {
		go func() {
			defer doneWG.Done()
			var br io.Reader
			if spec.Body != "" {
				br = strings.NewReader(spec.Body)
			}
			req, rErr := http.NewRequestWithContext(ctx, spec.Method, spec.TargetURL, br)
			if rErr == nil {
				for k, v := range spec.Headers {
					req.Header.Set(k, v)
				}
			}
			readyWG.Done()
			<-releaseCh

			if rErr != nil {
				return
			}
			resp, doErr := client.Do(req)
			if doErr != nil {
				mu.Lock()
				hist["transport_error"]++
				mu.Unlock()
				return
			}
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
			_ = resp.Body.Close()
			bSum := sha256.Sum256(raw)

			mu.Lock()
			codeKey := strconv.Itoa(resp.StatusCode)
			hist[codeKey]++
			bodyHashes[hex.EncodeToString(bSum[:])] = true
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				success2xx++
			}
			mu.Unlock()
		}()
	}

	readyWG.Wait()
	burstStart := time.Now()
	close(releaseCh)
	doneWG.Wait()
	spanMS := int(time.Since(burstStart).Milliseconds())

	inconsistent := spec.Method != http.MethodGet && spec.Method != http.MethodHead &&
		success2xx > 1 && (len(hist) > 1 || len(bodyHashes) > 1)

	return ConcurrencyCheckResult{
		TargetURL:                 spec.TargetURL,
		Method:                    spec.Method,
		BurstCount:                count,
		StatusHistogram:           hist,
		Success2xxCount:           success2xx,
		UniqueResponseHashes:      len(bodyHashes),
		WindowSpanMS:              spanMS,
		InconsistentStateDetected: inconsistent,
	}, nil
}

func ComputeLineDiff(baseline, replay string) []DiffLine {
	a := splitBoundedLines(baseline, maxDiffLines)
	b := splitBoundedLines(replay, maxDiffLines)

	dp := make([][]int, len(a)+1)
	for i := range dp {
		dp[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = 1 + dp[i+1][j+1]
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	var out []DiffLine
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		if a[i] == b[j] {
			out = append(out, DiffLine{Kind: "same", Text: a[i]})
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			out = append(out, DiffLine{Kind: "removed", Text: a[i]})
			i++
		} else {
			out = append(out, DiffLine{Kind: "added", Text: b[j]})
			j++
		}
	}
	for ; i < len(a); i++ {
		out = append(out, DiffLine{Kind: "removed", Text: a[i]})
	}
	for ; j < len(b); j++ {
		out = append(out, DiffLine{Kind: "added", Text: b[j]})
	}
	return out
}

func clampBurstCount(n int) int {
	if n < 2 {
		return 4
	}
	if n > 8 {
		return 8
	}
	return n
}

func splitBoundedLines(s string, max int) []string {
	if s == "" {
		return nil
	}
	norm := strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	if len(lines) > max {
		return lines[:max]
	}
	return lines
}

func splitWireBody(wire string) string {
	if idx := strings.Index(wire, "\r\n\r\n"); idx >= 0 {
		return wire[idx+4:]
	}
	if idx := strings.Index(wire, "\n\n"); idx >= 0 {
		return wire[idx+2:]
	}
	return wire
}

func buildSanitizedReqWire(method, path, hostHdr string, hdrs map[string]string, body string, sensitive map[string]string) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\n", method, path, hostHdr))
	for k, v := range hdrs {
		if strings.EqualFold(k, "host") {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		if sensitiveForgeHeaders[lk] {
			sensitive["req."+lk] = v
			sb.WriteString(fmt.Sprintf("%s: [ENCRYPTED_AT_REST]\r\n", k))
		} else {
			sb.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
		}
	}
	sb.WriteString("\r\n")
	sb.WriteString(body)
	return sb.String()
}

func buildSanitizedRespWire(status int, hdr http.Header, body string, sensitive map[string]string) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("HTTP/1.1 %d Replay\r\n", status))
	for k, vals := range hdr {
		lk := strings.ToLower(strings.TrimSpace(k))
		joined := strings.Join(vals, "; ")
		if sensitiveForgeHeaders[lk] {
			sensitive["resp."+lk] = joined
			sb.WriteString(fmt.Sprintf("%s: [ENCRYPTED_AT_REST]\r\n", k))
		} else {
			sb.WriteString(fmt.Sprintf("%s: %s\r\n", k, joined))
		}
	}
	sb.WriteString("\r\n")
	sb.WriteString(body)
	return sb.String()
}

func storeBlob(ctx context.Context, store *db.Store, mediaType string, content []byte) string {
	sum := sha256.Sum256(content)
	shaHex := hex.EncodeToString(sum[:])
	_, _ = store.Pool.Exec(
		ctx,
		`INSERT INTO evidence_blobs (sha256_hex, media_type, compression, byte_size, content_bytes)
		 VALUES (
		     $1,
		     $2,
		     'none',
		     $3,
		     $4
		 ) ON CONFLICT (sha256_hex) DO NOTHING`,
		shaHex,
		mediaType,
		int64(len(content)),
		content,
	)
	return shaHex
}

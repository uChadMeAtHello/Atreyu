package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"atreyu/internal/auth"
	"atreyu/internal/chains"
	"atreyu/internal/cli"
	"atreyu/internal/db"
	"atreyu/internal/forge"
	"atreyu/internal/graph"
	"atreyu/internal/guard"
	"atreyu/internal/recon"
	"atreyu/internal/whitebox"
)

func NewV2Handler(
	d Deps,
	chainsSvc *chains.Service,
	forgeSvc *forge.Service,
	whiteboxSvc *whitebox.Service,
) http.Handler {
	base := NewHandler(d)
	if d.Auth == nil {
		return base
	}

	cliSvc := cli.NewService(d.Store, d.Cipher, d.Graph, d.Guard, forgeSvc)

	if d.Store != nil {
		_, _ = d.Store.Pool.Exec(
			context.Background(),
			`INSERT INTO exploration_nodes (operation_id, node_type, status, title, body)
			 SELECT o.id, 'goal', 'open', o.name, o.goal_prompt
			 FROM operations o
			 WHERE NOT EXISTS (
			     SELECT 1 FROM exploration_nodes n
			     WHERE n.operation_id = o.id AND n.node_type = 'goal'
			 )`,
		)
	}
	if d.Graph != nil && d.Guard != nil {
		if wsList, err := d.Graph.ListWorkspaces(context.Background()); err == nil && len(wsList) > 0 {
			for _, w := range wsList {
				_ = d.Guard.SyncWorkspaceROEToRunner(context.Background(), w.ID)
			}
		}
	}

	v2Mux := http.NewServeMux()
	var fullV2Handler http.Handler

	v2Mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		base.ServeHTTP(rec, r)
		var payload map[string]any
		if json.Unmarshal(rec.Body.Bytes(), &payload) == nil {
			payload["phase"] = "14-v2.0.0-Complete8of8"
			payload["frontier_openai_ready"] = true
			payload["kill_chain_engine_ready"] = chainsSvc != nil
			payload["packet_forge_ready"] = forgeSvc != nil
			payload["whitebox_sast_dast_ready"] = whiteboxSvc != nil
			payload["guarded_cli_ready"] = true
			writeJSON(w, rec.Code, payload)
			return
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	})

	// Auto-seed root Goal node whenever an Assessment is created
	if d.Graph != nil {
		v2Mux.HandleFunc("POST /api/v1/operations", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			var body struct {
				WorkspaceID  string `json:"workspace_id"`
				Name         string `json:"name"`
				GoalPrompt   string `json:"goal_prompt"`
				NoiseProfile string `json:"noise_profile"`
				MaxWorkers   int    `json:"max_workers"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
				return
			}
			if body.WorkspaceID == "" {
				ws, _ := d.Graph.ListWorkspaces(r.Context())
				if len(ws) > 0 {
					body.WorkspaceID = ws[0].ID
				}
			}
			if strings.TrimSpace(body.Name) == "" || strings.TrimSpace(body.GoalPrompt) == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name and goal_prompt are required"})
				return
			}
			uid := p.UserID
			maxTok := 300000
			maxTurns := 50
			if d.Cfg != nil {
				maxTok = d.Cfg.DefaultTaskTokens
				maxTurns = d.Cfg.DefaultTaskTurns
			}
			op, err := d.Graph.CreateOperation(
				r.Context(), body.WorkspaceID, strings.TrimSpace(body.Name), strings.TrimSpace(body.GoalPrompt),
				body.NoiseProfile, body.MaxWorkers, maxTok, maxTurns, &uid,
			)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}

			_, _ = d.Graph.CreateNode(r.Context(), graph.NodeInput{
				OperationID: op.ID,
				NodeType:    "goal",
				Status:      "open",
				Title:       op.Name,
				Body:        op.GoalPrompt,
			})

			if d.Store != nil {
				_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
					ActorUserID: &uid,
					Action:      "OPERATION_CREATED",
					TargetType:  "operation",
					TargetID:    op.ID,
					IPAddress:   auth.ExtractClientIP(r.RemoteAddr),
				})
			}
			if d.SSE != nil {
				d.SSE.Publish(TelemetryEvent{
					EventType:   "OPERATION_CREATED",
					OperationID: op.ID,
					Role:        "operator",
					Message:     "Created operation: " + op.Name,
				})
			}
			writeJSON(w, http.StatusCreated, map[string]any{"operation": op})
		}))
	}

	if d.Swarm != nil {
		v2Mux.HandleFunc("POST /api/v1/operations/{id}/start", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			id := r.PathValue("id")
			if err := d.Swarm.StartOperation(context.Background(), id); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			if d.Store != nil {
				uid := p.UserID
				_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
					ActorUserID: &uid,
					Action:      "OPERATION_STARTED",
					TargetType:  "operation",
					TargetID:    id,
					IPAddress:   auth.ExtractClientIP(r.RemoteAddr),
				})
			}
			writeJSON(w, http.StatusOK, map[string]string{"status": "running", "operation_id": id})
		}))
	}

	if d.Guard != nil {
		v2Mux.HandleFunc("GET /api/v1/workspaces/{id}/scope", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			rules, err := d.Guard.ListScopeRules(r.Context(), r.PathValue("id"))
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			sort.SliceStable(rules, func(i, j int) bool {
				if rules[i].RuleEffect != rules[j].RuleEffect {
					return rules[i].RuleEffect == "allow"
				}
				return false
			})
			writeJSON(w, http.StatusOK, map[string]any{"scope_rules": rules})
		}))

		v2Mux.HandleFunc("POST /api/v1/workspaces/{id}/scope", d.Auth.RequireRole("admin", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			wsID := r.PathValue("id")
			var in guard.ScopeRule
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&in); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
				return
			}
			in.Pattern = normalizeScopePattern(in.TargetKind, in.Pattern)
			created, err := d.Guard.CreateScopeRule(r.Context(), wsID, in)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			if d.Store != nil {
				uid := p.UserID
				_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
					ActorUserID: &uid,
					Action:      "SCOPE_RULE_ADDED",
					TargetType:  "workspace",
					TargetID:    wsID,
					IPAddress:   auth.ExtractClientIP(r.RemoteAddr),
					Metadata:    map[string]any{"effect": created.RuleEffect, "kind": created.TargetKind, "pattern": created.Pattern},
				})
			}
			if d.SSE != nil {
				d.SSE.Publish(TelemetryEvent{
					EventType: "SCOPE_UPDATED",
					Role:      "guard",
					Message:   "ROE scope rule added: " + created.Pattern,
					Payload:   map[string]any{"workspace_id": wsID, "rule": created},
				})
			}
			writeJSON(w, http.StatusCreated, map[string]any{"scope_rule": created})
		}))
	}

	if forgeSvc != nil && d.Store != nil && d.Guard != nil {
		v2Mux.HandleFunc("POST /api/v1/approvals/{id}/decide", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			id := r.PathValue("id")
			var toolName, opID, wsID string
			err := d.Store.Pool.QueryRow(
				r.Context(),
				`SELECT ar.tool_name, ar.operation_id::text, o.workspace_id::text
				 FROM approval_requests ar
				 JOIN operations o ON o.id = ar.operation_id
				 WHERE ar.id = $1`,
				id,
			).Scan(&toolName, &opID, &wsID)
			if err != nil || toolName != "forge_concurrency_check" {
				base.ServeHTTP(w, r)
				return
			}

			var body struct {
				Approve bool   `json:"approve"`
				Reason  string `json:"reason"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
				return
			}
			if !body.Approve {
				_, _ = d.Store.Pool.Exec(
					r.Context(),
					`UPDATE approval_requests SET status = 'denied', decided_at = NOW() WHERE id = $1`,
					id,
				)
				writeJSON(w, http.StatusOK, map[string]any{"status": "denied"})
				return
			}

			rules, err := d.Guard.ListScopeRules(r.Context(), wsID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			raceRes, err := forgeSvc.ExecuteApprovedConcurrencyCheck(r.Context(), rules, id, p.UserID)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}

			if raceRes.InconsistentStateDetected && d.Graph != nil && opID != "" {
				_, _ = d.Graph.ReportFinding(r.Context(), graph.FindingInput{
					WorkspaceID: wsID,
					OperationID: opID,
					Title:       fmt.Sprintf("CWE-362 Concurrent TOCTOU Race Window Confirmed on %s %s", raceRes.Method, raceRes.TargetURL),
					Severity:    "high",
					ProofMarkdown: fmt.Sprintf(
						"Barrier-synchronized `%dx` burst completed in `%d ms` with `%d` simultaneous `2xx` state transitions (`%d` distinct response hashes).",
						raceRes.BurstCount, raceRes.WindowSpanMS, raceRes.Success2xxCount, raceRes.UniqueResponseHashes,
					),
				})
			}
			if d.SSE != nil {
				d.SSE.Publish(TelemetryEvent{
					EventType:   "CONCURRENCY_CHECK_COMPLETED",
					OperationID: opID,
					Role:        "packet_forge",
					Message:     fmt.Sprintf("Concurrency check %s: %d/%d 2xx (race=%v)", raceRes.TargetURL, raceRes.Success2xxCount, raceRes.BurstCount, raceRes.InconsistentStateDetected),
					Payload:     map[string]any{"result": raceRes},
				})
			}
			writeJSON(w, http.StatusOK, raceRes)
		}))
	}

	// Guarded In-App Linux Sandbox CLI & PowerShell Security CLI Endpoints
	v2Mux.HandleFunc("POST /api/v1/workspaces/{id}/cli/linux", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
		wsID := r.PathValue("id")
		var body struct {
			OperationID string `json:"operation_id"`
			CommandLine string `json:"command_line"`
			TargetHint  string `json:"target_hint"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		res := cliSvc.ExecuteLinux(r.Context(), wsID, body.OperationID, body.CommandLine, body.TargetHint)
		if d.Store != nil {
			uid := p.UserID
			_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
				ActorUserID: &uid,
				Action:      "CLI_LINUX_EXEC",
				TargetType:  "workspace",
				TargetID:    wsID,
				IPAddress:   auth.ExtractClientIP(r.RemoteAddr),
				Metadata:    map[string]any{"status": res.Status, "exit_code": res.ExitCode},
			})
		}
		if d.SSE != nil {
			d.SSE.Publish(TelemetryEvent{
				EventType:   "CLI_LINUX_EXECUTED",
				OperationID: body.OperationID,
				Role:        "linux_cli",
				Message:     body.CommandLine + " -> " + res.Status,
			})
		}
		writeJSON(w, http.StatusOK, res)
	}))

	v2Mux.HandleFunc("POST /api/v1/workspaces/{id}/cli/powershell", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
		wsID := r.PathValue("id")
		var body struct {
			OperationID string `json:"operation_id"`
			Script      string `json:"script"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 131072)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		internalDispatch := func(ctx context.Context, method, path, reqBody string) (int, []byte, error) {
			subReq, err := http.NewRequestWithContext(ctx, method, path, strings.NewReader(reqBody))
			if err != nil {
				return 0, nil, err
			}
			if ck := r.Header.Get("Cookie"); ck != "" {
				subReq.Header.Set("Cookie", ck)
			}
			if csrf := r.Header.Get("X-CSRF-Token"); csrf != "" {
				subReq.Header.Set("X-CSRF-Token", csrf)
			}
			if authHdr := r.Header.Get("Authorization"); authHdr != "" {
				subReq.Header.Set("Authorization", authHdr)
			}
			if reqBody != "" {
				subReq.Header.Set("Content-Type", "application/json")
			}
			rec := httptest.NewRecorder()
			fullV2Handler.ServeHTTP(rec, subReq)
			return rec.Code, rec.Body.Bytes(), nil
		}

		res := cliSvc.ExecutePowerShell(r.Context(), wsID, body.OperationID, body.Script, internalDispatch)
		if d.Store != nil {
			uid := p.UserID
			_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
				ActorUserID: &uid,
				Action:      "CLI_POWERSHELL_EXEC",
				TargetType:  "workspace",
				TargetID:    wsID,
				IPAddress:   auth.ExtractClientIP(r.RemoteAddr),
				Metadata:    map[string]any{"status": res.Status, "reset": res.WorkspaceReset},
			})
		}
		if d.SSE != nil && !res.WorkspaceReset {
			d.SSE.Publish(TelemetryEvent{
				EventType:   "CLI_POWERSHELL_EXECUTED",
				OperationID: body.OperationID,
				Role:        "powershell_cli",
				Message:     "PS> " + res.Status,
			})
		}
		writeJSON(w, http.StatusOK, res)
	}))

	// Phase 11: Multi-Hop Kill-Chains, Logic Hypotheses & Multimodal Vision
	if chainsSvc != nil {
		v2Mux.HandleFunc("GET /api/v1/workspaces/{id}/chains", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			list, err := chainsSvc.ListKillChains(r.Context(), r.PathValue("id"))
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"chains": list})
		}))

		v2Mux.HandleFunc("POST /api/v1/workspaces/{id}/chains/synthesize", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			wsID := r.PathValue("id")
			var body struct {
				OperationID string `json:"operation_id"`
			}
			_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
			synthesized, err := chainsSvc.SynthesizeKillChains(r.Context(), wsID, body.OperationID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			if d.SSE != nil {
				d.SSE.Publish(TelemetryEvent{
					EventType:   "KILL_CHAINS_SYNTHESIZED",
					OperationID: body.OperationID,
					Role:        "chain_synthesizer",
					Message:     "Synthesized MITRE ATT&CK / OWASP multi-hop kill-chains",
					Payload:     map[string]any{"count": len(synthesized)},
				})
			}
			writeJSON(w, http.StatusOK, map[string]any{"chains": synthesized})
		}))

		v2Mux.HandleFunc("GET /api/v1/workspaces/{id}/hypotheses", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			list, err := chainsSvc.ListHypotheses(r.Context(), r.PathValue("id"))
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"hypotheses": list})
		}))

		v2Mux.HandleFunc("POST /api/v1/workspaces/{id}/hypotheses/generate", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			wsID := r.PathValue("id")
			var body struct {
				OperationID string `json:"operation_id"`
			}
			_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
			hyps, err := chainsSvc.GenerateLogicHypotheses(r.Context(), wsID, body.OperationID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			if d.SSE != nil {
				d.SSE.Publish(TelemetryEvent{
					EventType:   "HYPOTHESES_GENERATED",
					OperationID: body.OperationID,
					Role:        "hypothesis",
					Message:     "Generated business-logic verification hypotheses",
					Payload:     map[string]any{"count": len(hyps)},
				})
			}
			writeJSON(w, http.StatusOK, map[string]any{"hypotheses": hyps})
		}))

		v2Mux.HandleFunc("POST /api/v1/workspaces/{id}/vision/extract", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			wsID := r.PathValue("id")
			var body struct {
				OperationID  string `json:"operation_id"`
				ImageDataURI string `json:"image_data_uri"`
				ContextHint  string `json:"context_hint"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 6*1024*1024)).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
				return
			}
			rules, err := d.Guard.ListScopeRules(r.Context(), wsID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			res, err := chainsSvc.ExtractSurfaceFromDiagram(r.Context(), rules, wsID, body.OperationID, body.ImageDataURI, body.ContextHint)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, res)
		}))
	}

	// Phase 12: Packet Forge Repeater/Differ (+ Auto-Cluster on Promote to Finding!)
	if forgeSvc != nil {
		v2Mux.HandleFunc("GET /api/v1/workspaces/{id}/forge/runs", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			list, err := forgeSvc.ListForgeRuns(r.Context(), r.PathValue("id"))
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"runs": list})
		}))

		v2Mux.HandleFunc("POST /api/v1/workspaces/{id}/forge/replay", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			wsID := r.PathValue("id")
			var req forge.ForgeReplayRequest
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512*1024)).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
				return
			}
			req.WorkspaceID = wsID
			rules, err := d.Guard.ListScopeRules(r.Context(), wsID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			res, err := forgeSvc.SendAndDiff(r.Context(), rules, req)
			if err != nil {
				code := http.StatusBadRequest
				if strings.HasPrefix(err.Error(), "roe_blocked:") {
					code = http.StatusForbidden
				}
				writeJSON(w, code, map[string]string{"error": err.Error()})
				return
			}

			if u, pErr := url.Parse(req.TargetURL); pErr == nil && d.Store != nil {
				host, port, hpErr := guard.ParseTargetHostPort(req.TargetURL)
				if hpErr == nil {
					if d.Graph != nil {
						portCopy := port
						pathPart := u.Path
						if pathPart == "" {
							pathPart = "/"
						}
						canon := fmt.Sprintf("%s://%s%s", strings.ToLower(u.Scheme), net.JoinHostPort(host, strconv.Itoa(port)), pathPart)
						_, _ = d.Graph.UpsertAssets(r.Context(), wsID, []graph.AssetInput{{
							AssetType:      "endpoint",
							CanonicalValue: canon,
							Host:           host,
							Port:           &portCopy,
						}})
					}

					sensMap := make(map[string]string)
					if res.ReplayTrafficID != "" && d.Cipher != nil {
						var encHdr string
						_ = d.Store.Pool.QueryRow(
							r.Context(),
							`SELECT sensitive_headers_enc FROM traffic_records WHERE id = $1`,
							res.ReplayTrafficID,
						).Scan(&encHdr)
						if encHdr != "" {
							if plainHdr, dErr := d.Cipher.Decrypt("traffic_records.sensitive_headers", res.ReplayTrafficID, encHdr); dErr == nil {
								_ = json.Unmarshal(plainHdr, &sensMap)
							}
						}
					}

					_, _ = recon.AnalyzeAndPersistPG(r.Context(), d.Store, wsID, req.OperationID, res.ReplayTrafficID, recon.ExchangeInput{
						Scheme:           strings.ToLower(u.Scheme),
						Host:             host,
						Port:             port,
						Path:             u.Path,
						RawRequest:       []byte(res.SanitizedRequest),
						RawResponse:      []byte(res.SanitizedResponse),
						SensitiveHeaders: sensMap,
					})
				}
			}

			if d.SSE != nil {
				d.SSE.Publish(TelemetryEvent{
					EventType:   "PACKET_FORGE_REPLAYED",
					OperationID: req.OperationID,
					Role:        "packet_forge",
					Message:     req.Method + " " + req.TargetURL,
					Payload:     map[string]any{"status": res.ReplayStatus, "byte_delta": res.ByteDelta},
				})
			}
			writeJSON(w, http.StatusOK, res)
		}))

		v2Mux.HandleFunc("POST /api/v1/workspaces/{id}/forge/runs/{runId}/promote", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			wsID := r.PathValue("id")
			runID := r.PathValue("runId")
			var body struct {
				Title    string `json:"title"`
				Severity string `json:"severity"`
				Notes    string `json:"notes"`
			}
			_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&body)

			// Auto-create an Assessment if Workspace currently has 0 operations so Promote NEVER fails!
			if d.Store != nil && d.Graph != nil {
				var opCount int
				_ = d.Store.Pool.QueryRow(r.Context(), `SELECT COUNT(*) FROM operations WHERE workspace_id = $1`, wsID).Scan(&opCount)
				if opCount == 0 {
					uid := p.UserID
					if op, cErr := d.Graph.CreateOperation(r.Context(), wsID, "Packet Forge Assessment", "Auto-created assessment for Packet Forge promoted findings.", "quiet", 2, 300000, 50, &uid); cErr == nil {
						_, _ = d.Graph.CreateNode(r.Context(), graph.NodeInput{
							OperationID: op.ID,
							NodeType:    "goal",
							Status:      "open",
							Title:       op.Name,
							Body:        op.GoalPrompt,
						})
					}
				}
			}

			rec, err := forgeSvc.PromoteRunToFinding(r.Context(), wsID, runID, body.Title, body.Severity, body.Notes)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}

			// Immediately auto-cluster into Vulnerability Cases so it appears in Command Studio right away!
			casesCount := 0
			if d.Cases != nil {
				if cl, cErr := d.Cases.AutoClusterWorkspace(r.Context(), wsID); cErr == nil {
					casesCount = cl.CasesCreatedOrUpdated
				}
			}
			if d.SSE != nil {
				d.SSE.Publish(TelemetryEvent{
					EventType:   "FINDING_PROMOTED",
					OperationID: rec.OperationID,
					Role:        "packet_forge",
					Message:     "Promoted & grouped into Cases: " + rec.Title,
				})
			}
			writeJSON(w, http.StatusCreated, map[string]any{
				"finding":       rec,
				"cases_grouped": casesCount,
			})
		}))

		v2Mux.HandleFunc("POST /api/v1/workspaces/{id}/forge/concurrency/queue", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			wsID := r.PathValue("id")
			var req forge.ConcurrencyCheckRequest
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
				return
			}
			req.WorkspaceID = wsID
			rules, err := d.Guard.ListScopeRules(r.Context(), wsID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			queued, err := forgeSvc.QueueConcurrencyVerify(r.Context(), rules, req)
			if err != nil {
				code := http.StatusBadRequest
				if strings.HasPrefix(err.Error(), "roe_blocked:") {
					code = http.StatusForbidden
				}
				writeJSON(w, code, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusAccepted, queued)
		}))

		v2Mux.HandleFunc("POST /api/v1/workspaces/{id}/forge/concurrency/{approvalId}/run", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			wsID := r.PathValue("id")
			appID := r.PathValue("approvalId")
			rules, err := d.Guard.ListScopeRules(r.Context(), wsID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			res, err := forgeSvc.ExecuteApprovedConcurrencyCheck(r.Context(), rules, appID, p.UserID)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, res)
		}))

		v2Mux.HandleFunc("GET /api/v1/workspaces/{id}/regression", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			wsID := r.PathValue("id")
			caseID := r.URL.Query().Get("case_id")
			format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
			bundle, err := forgeSvc.ExportRegressionSuite(r.Context(), wsID, caseID)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			switch format {
			case "ps1":
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Header().Set("Content-Disposition", `attachment; filename="verify-fix.ps1"`)
				_, _ = w.Write([]byte(bundle.PowerShellSuite))
			case "sh":
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Header().Set("Content-Disposition", `attachment; filename="verify-fix.sh"`)
				_, _ = w.Write([]byte(bundle.POSIXShellSuite))
			default:
				writeJSON(w, http.StatusOK, bundle)
			}
		}))
	}

	// Phase 14 (#8): Hybrid Source-to-Surface SAST + DAST Engine
	if whiteboxSvc != nil {
		v2Mux.HandleFunc("GET /api/v1/workspaces/{id}/whitebox/scans", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			list, err := whiteboxSvc.ListScans(r.Context(), r.PathValue("id"))
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"scans": list})
		}))

		v2Mux.HandleFunc("POST /api/v1/workspaces/{id}/whitebox/analyze", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			wsID := r.PathValue("id")
			var req whitebox.AnalyzeRequest
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024*1024)).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
				return
			}
			req.WorkspaceID = wsID
			rules, err := d.Guard.ListScopeRules(r.Context(), wsID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			report, err := whiteboxSvc.AnalyzeAndFuse(r.Context(), rules, req)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			if d.SSE != nil {
				d.SSE.Publish(TelemetryEvent{
					EventType:   "WHITEBOX_FUSION_COMPLETED",
					OperationID: req.OperationID,
					Role:        "whitebox_sast",
					Message:     "Fused source routes & SAST sinks into Attack Surface",
					Payload: map[string]any{
						"routes":      len(report.Routes),
						"unprotected": report.UnprotectedRoutes,
						"sinks":       len(report.Sinks),
					},
				})
			}
			writeJSON(w, http.StatusOK, report)
		}))
	}

	v2Mux.Handle("/", base)

	fullV2Handler = SecurityHeadersMiddleware(d.Auth.BasicAuthPerimeter(v2Mux))
	return fullV2Handler
}

func normalizeScopePattern(kind, raw string) string {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if kind == "host_port" && strings.Contains(trimmed, "://") {
		if h, p, err := guard.ParseTargetHostPort(trimmed); err == nil {
			return net.JoinHostPort(h, strconv.Itoa(p))
		}
	}
	if kind == "domain" && strings.Contains(trimmed, "://") {
		if u, err := url.Parse(trimmed); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	return strings.TrimRight(trimmed, "/")
}

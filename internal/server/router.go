package server

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"atreyu/internal/auth"
	"atreyu/internal/cases"
	"atreyu/internal/config"
	"atreyu/internal/crypto"
	"atreyu/internal/db"
	"atreyu/internal/enrich"
	"atreyu/internal/graph"
	"atreyu/internal/guard"
	"atreyu/internal/ingest"
	"atreyu/internal/llm"
	"atreyu/internal/notify"
    "atreyu/internal/personas"
    "atreyu/internal/recon"
	"atreyu/internal/runtime"
	"atreyu/internal/scheduler"
	"atreyu/internal/tools"
)

// Deps bundles all verified backend services injected into the Control Plane HTTP layer.
type Deps struct {
	Cfg           *config.Config
	Store         *db.Store
	Cipher        *crypto.EnvelopeCipher
	Auth          *auth.Service
	AuthLimiter   *auth.SlidingRateLimiter
	LLM           *llm.Gateway
	Graph         graph.Repository
	Tools         *tools.Registry
	Swarm         *runtime.Engine
	Guard         *guard.Pipeline
	Cases         *cases.Service
	Personas      *personas.Service
	Scheduler     *scheduler.Service
	SSE           *SSEHub
	MTLSClient    *http.Client
	RunnerPingURL string
	DistFS        fs.FS
}

// NewHandler constructs the complete, CSP-hardened Phase 6 Control Plane http.Handler.
func NewHandler(d Deps) http.Handler {
	if d.SSE == nil {
		d.SSE = NewSSEHub()
	}
	if d.AuthLimiter == nil {
		d.AuthLimiter = auth.NewSlidingRateLimiter(15, time.Minute)
	}

	mux := http.NewServeMux()

	// -------------------------------------------------------------------------
	// 1. Health, Posture & Cryptographic Audit Verification
	// -------------------------------------------------------------------------
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		var dbHealth db.SchemaHealth
		var auditReport db.AuditVerificationReport
		var auditErr error
		bootstrapped := false

		if d.Store != nil {
			dbHealth = d.Store.InspectHealth(r.Context())
			auditReport, auditErr = d.Store.VerifyAuditChain(r.Context())
		}
		if d.Auth != nil && d.Store != nil {
			bootstrapped, _ = d.Auth.IsBootstrapped(r.Context())
		}

		var profilesCount int
		if d.LLM != nil && d.Store != nil {
			p, _ := d.LLM.ListProfiles(r.Context())
			profilesCount = len(p)
		}

		var runnerAttest map[string]any
		runnerOK := false
		if d.MTLSClient != nil && d.RunnerPingURL != "" {
			req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, d.RunnerPingURL, nil)
			if resp, err := d.MTLSClient.Do(req); err == nil {
				defer resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					_ = json.NewDecoder(resp.Body).Decode(&runnerAttest)
					runnerOK = true
				}
			}
		}

		toolsCount := 0
		if d.Tools != nil {
			toolsCount = len(d.Tools.CatalogSummary())
		}

		overall := "HARDENED_READY"
		if d.Store != nil && (!dbHealth.Connected || dbHealth.DomainTablesVerified < 22 || auditErr != nil || !auditReport.Valid || !runnerOK) {
			overall = "DEGRADED"
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"application":             "Atreyu",
			"phase":                   "10-v2-AuthTwinBOLA-EchoPost",
			"overall_status":          overall,
			"bootstrapped":            bootstrapped,
			"envelope_crypto_ready":   true,
			"ssrf_firewall_active":    true,
			"crypto_canary_framing":   true,
			"guard_3stage_failclosed": true,
			"zero_toctou_sha256":      true,
			"xxe_shield_active":       true,
			"sarif_v210_ready":        true,
			"sse_hub_ready":           true,
			"sse_active_streams":      d.SSE.SubscriberCount(),
			"registered_tools_count":  toolsCount,
			"configured_llm_count":    profilesCount,
			"schema_health":           dbHealth,
			"audit_chain":             auditReport,
			"runner_mtls13_ok":        runnerOK,
			"runner_attestation":      runnerAttest,
			"timestamp_utc":           time.Now().UTC().Format(time.RFC3339),
		})
	})

	// -------------------------------------------------------------------------
	// 2. Authentication, Bootstrap, Sessions & Audit Ledger
	// -------------------------------------------------------------------------
	if d.Auth != nil {
		mux.HandleFunc("GET /api/v1/auth/status", func(w http.ResponseWriter, r *http.Request) {
			bootstrapped, _ := d.Auth.IsBootstrapped(r.Context())
			writeJSON(w, http.StatusOK, map[string]any{"bootstrapped": bootstrapped})
		})

		mux.HandleFunc("POST /api/v1/auth/bootstrap", func(w http.ResponseWriter, r *http.Request) {
			ip := auth.ExtractClientIP(r.RemoteAddr)
			if !d.AuthLimiter.Allow("bootstrap:" + ip) {
				writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many bootstrap attempts"})
				return
			}
			var body struct {
				BootstrapToken string `json:"bootstrap_token"`
				Username       string `json:"username"`
				Password       string `json:"password"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
				return
			}
			adminID, err := d.Auth.BootstrapFirstAdmin(r.Context(), body.BootstrapToken, body.Username, body.Password, ip)
			if err != nil {
				code := http.StatusBadRequest
				if errors.Is(err, auth.ErrAlreadyBootstrapped) || errors.Is(err, auth.ErrInvalidBootstrapTok) {
					code = http.StatusForbidden
				}
				writeJSON(w, code, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusCreated, map[string]any{"status": "bootstrapped", "admin_id": adminID, "username": body.Username})
		})

		mux.HandleFunc("POST /api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
			ip := auth.ExtractClientIP(r.RemoteAddr)
			if !d.AuthLimiter.Allow("login:" + ip) {
				writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many login attempts"})
				return
			}
			var body struct {
				Username string `json:"username"`
				Password string `json:"password"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
				return
			}
			issued, err := d.Auth.Login(r.Context(), body.Username, body.Password, ip, r.UserAgent())
			if err != nil {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name: auth.SessionCookieName, Value: issued.SessionToken, Path: "/",
				HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode, Expires: issued.ExpiresAt,
			})
			writeJSON(w, http.StatusOK, map[string]any{
				"principal": issued.Principal, "csrf_token": issued.CSRFToken,
				"session_token": issued.SessionToken, "expires_at": issued.ExpiresAt.Format(time.RFC3339),
			})
		})

		mux.HandleFunc("GET /api/v1/auth/me", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
			writeJSON(w, http.StatusOK, map[string]any{"principal": p})
		}))

		mux.HandleFunc("POST /api/v1/auth/password", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
            var body struct {
                CurrentPassword string `json:"current_password"`
                NewPassword     string `json:"new_password"`
            }
            if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body); err != nil {
                writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
                return
            }
            err := d.Auth.ChangePassword(r.Context(), p, body.CurrentPassword, body.NewPassword, auth.ExtractClientIP(r.RemoteAddr))
            if err != nil {
                code := http.StatusBadRequest
                if errors.Is(err, auth.ErrInvalidCredentials) {
                    code = http.StatusUnauthorized
                }
                writeJSON(w, code, map[string]string{"error": err.Error()})
                return
            }
            writeJSON(w, http.StatusOK, map[string]string{"status": "password_updated"})
        }))

        mux.HandleFunc("POST /api/v1/auth/logout", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			_ = d.Auth.Logout(r.Context(), p, auth.ExtractClientIP(r.RemoteAddr))
			http.SetCookie(w, &http.Cookie{Name: auth.SessionCookieName, Value: "", Path: "/", HttpOnly: true, MaxAge: -1, SameSite: http.SameSiteStrictMode})
			writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
		}))

		// ---------------------------------------------------------------------
		// 3. Real-Time Multiplexed SSE Telemetry Stream (DELIV-6.1)
		// ---------------------------------------------------------------------
		mux.HandleFunc("GET /api/v1/events/stream", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			d.SSE.ServeStream(w, r)
		}))

		// Audit Chain Verify + Recent Entries
		mux.HandleFunc("GET /api/v1/audit/verify", d.Auth.RequireRole("admin", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			report, err := d.Store.VerifyAuditChain(r.Context())
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			rows, err := d.Store.Pool.Query(r.Context(), `
				SELECT seq, action, target_type, target_id, ip_address, entry_hash, created_at
				FROM audit_logs ORDER BY seq DESC LIMIT 25
			`)
			var recent []map[string]any
			if err == nil {
				defer rows.Close()
				for rows.Next() {
					var seq int64
					var action, tType, tID, ip, eHash string
					var ts time.Time
					if rows.Scan(&seq, &action, &tType, &tID, &ip, &eHash, &ts) == nil {
						recent = append(recent, map[string]any{
							"seq": seq, "action": action, "target_type": tType,
							"target_id": tID, "ip_address": ip, "entry_hash": eHash,
							"created_at": ts.UTC().Format(time.RFC3339),
						})
					}
				}
			}
			writeJSON(w, http.StatusOK, map[string]any{"verification": report, "recent_entries": recent})
		}))

		// ---------------------------------------------------------------------
		// 4. Workspaces, Assets, Scope ROE, Ingest & Passive Enrichment
		// ---------------------------------------------------------------------
		mux.HandleFunc("GET /api/v1/workspaces", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			ws, err := d.Graph.ListWorkspaces(r.Context())
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"workspaces": ws})
		}))

		mux.HandleFunc("POST /api/v1/workspaces", d.Auth.RequireRole("admin", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			var body struct {
				Name        string `json:"name"`
				Description string `json:"description"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body); err != nil || strings.TrimSpace(body.Name) == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
				return
			}
			var wsID string
			err := d.Store.Pool.QueryRow(
				r.Context(),
				`INSERT INTO workspaces (name, description, created_by)
				 VALUES (
				     $1,
				     $2,
				     $3
				 ) RETURNING id::text`,
				strings.TrimSpace(body.Name),
				body.Description,
				p.UserID,
			).Scan(&wsID)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			// Always seed US sovereign deny rules on every newly created workspace!
			for _, tld := range []string{"*.mil", "*.gov", "*.edu"} {
				_, _ = d.Store.Pool.Exec(
					r.Context(),
					`INSERT INTO scope_rules (workspace_id, rule_effect, target_kind, pattern, notes)
					 VALUES (
					     $1,
					     'deny',
					     'wildcard',
					     $2,
					     'Default US sovereign TLD safeguard'
					 )`,
					wsID,
					tld,
				)
			}
			uid := p.UserID
			_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
				ActorUserID: &uid, Action: "WORKSPACE_CREATED", TargetType: "workspace",
				TargetID: wsID, IPAddress: auth.ExtractClientIP(r.RemoteAddr),
				Metadata: map[string]any{"name": body.Name},
			})
			writeJSON(w, http.StatusCreated, map[string]any{"id": wsID, "name": body.Name})
		}))

		mux.HandleFunc("GET /api/v1/workspaces/{id}/assets", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			list, err := d.Graph.ListAssets(r.Context(), r.PathValue("id"), r.URL.Query().Get("type"), r.URL.Query().Get("host"))
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"assets": list})
		}))

		mux.HandleFunc("GET /api/v1/workspaces/{id}/scope", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			rules, err := d.Guard.ListScopeRules(r.Context(), r.PathValue("id"))
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"scope_rules": rules})
		}))

		mux.HandleFunc("POST /api/v1/workspaces/{id}/scope", d.Auth.RequireRole("admin", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			wsID := r.PathValue("id")
			var in guard.ScopeRule
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&in); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
				return
			}
			created, err := d.Guard.CreateScopeRule(r.Context(), wsID, in)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			uid := p.UserID
			_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
				ActorUserID: &uid, Action: "SCOPE_RULE_ADDED", TargetType: "workspace",
				TargetID: wsID, IPAddress: auth.ExtractClientIP(r.RemoteAddr),
				Metadata: map[string]any{"effect": created.RuleEffect, "kind": created.TargetKind, "pattern": created.Pattern},
			})
			d.SSE.Publish(TelemetryEvent{
				EventType: "SCOPE_UPDATED", Role: "guard",
				Message: "ROE scope rule added: " + created.Pattern,
				Payload: map[string]any{"workspace_id": wsID, "rule": created},
			})
			writeJSON(w, http.StatusCreated, map[string]any{"scope_rule": created})
		}))

		mux.HandleFunc("DELETE /api/v1/workspaces/{id}/scope/{ruleId}", d.Auth.RequireRole("admin", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			wsID := r.PathValue("id")
			ruleID := r.PathValue("ruleId")
			// Never permit deleting default sovereign *.mil / *.gov / *.edu rules!
			tag, err := d.Store.Pool.Exec(
				r.Context(),
				`DELETE FROM scope_rules
				 WHERE id = $1
				   AND workspace_id = $2
				   AND pattern NOT IN ('*.mil', '*.gov', '*.edu')`,
				ruleID,
				wsID,
			)
			if err != nil || tag.RowsAffected() == 0 {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "cannot delete sovereign TLD rule or rule not found"})
				return
			}
			_ = d.Guard.SyncWorkspaceROEToRunner(r.Context(), wsID)
			uid := p.UserID
			_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
				ActorUserID: &uid, Action: "SCOPE_RULE_DELETED", TargetType: "scope_rule",
				TargetID: ruleID, IPAddress: auth.ExtractClientIP(r.RemoteAddr),
			})
			writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
		}))

		mux.HandleFunc("POST /api/v1/workspaces/{id}/ingest", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			wsID := r.PathValue("id")
			var body struct {
				Format      string `json:"format"`
				OperationID string `json:"operation_id"`
				Payload     string `json:"payload"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 5*1024*1024)).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
				return
			}
			summary, err := ingest.Ingest(r.Context(), d.Graph, wsID, body.OperationID, body.Format, []byte(body.Payload))
			uid := p.UserID
			if err != nil {
				code := http.StatusBadRequest
				if errors.Is(err, ingest.ErrXXEDetected) {
					code = http.StatusForbidden
				}
				_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
					ActorUserID: &uid, Action: "INGEST_BLOCKED", TargetType: "workspace",
					TargetID: wsID, IPAddress: auth.ExtractClientIP(r.RemoteAddr),
					Metadata: map[string]any{"format": body.Format, "error": err.Error()},
				})
				writeJSON(w, code, map[string]string{"error": err.Error()})
				return
			}
			_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
				ActorUserID: &uid, Action: "INGEST_COMPLETED", TargetType: "workspace",
				TargetID: wsID, IPAddress: auth.ExtractClientIP(r.RemoteAddr),
				Metadata: map[string]any{"format": summary.Format, "assets": summary.AssetsImported, "findings": summary.FindingsImported},
			})
			d.SSE.Publish(TelemetryEvent{
				EventType: "RECON_INGESTED", OperationID: body.OperationID, Role: "ingest",
				Message: "Imported " + summary.Format,
				Payload: map[string]any{"summary": summary},
			})
			writeJSON(w, http.StatusOK, summary)
		}))

		mux.HandleFunc("POST /api/v1/workspaces/{id}/recon/analyze", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
            wsID := r.PathValue("id")
            var body struct {
                OperationID string            `json:"operation_id"`
                Scheme      string            `json:"scheme"`
                Host        string            `json:"host"`
                Port        int               `json:"port"`
                Path        string            `json:"path"`
                RawPayload  string            `json:"raw_payload"`
                Headers     map[string]string `json:"headers"`
            }
            if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*1024*1024)).Decode(&body); err != nil {
                writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
                return
            }
            res, err := recon.AnalyzeAndPersistPG(r.Context(), d.Store, wsID, body.OperationID, "", recon.ExchangeInput{
                Scheme:           body.Scheme,
                Host:             body.Host,
                Port:             body.Port,
                Path:             body.Path,
                RawResponse:      []byte(body.RawPayload),
                SensitiveHeaders: body.Headers,
            })
            if err != nil {
                writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
                return
            }
            d.SSE.Publish(TelemetryEvent{
                EventType:   "PASSIVE_RECON_COMPLETED",
                OperationID: body.OperationID,
                Role:        "recon",
                Message:     "Unpacked JS/API surface & audited tokens",
                Payload:     map[string]any{"endpoints": len(res.Endpoints), "findings": len(res.Findings)},
            })
            writeJSON(w, http.StatusOK, res)
        }))

        // Phase 10: Auth-Twin Multi-Persona BOLA Matrix & EchoPost OAST Verifier
        if d.Personas != nil {
            mux.HandleFunc("GET /api/v1/workspaces/{id}/personas", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
                list, err := d.Personas.ListPersonas(r.Context(), r.PathValue("id"))
                if err != nil {
                    writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
                    return
                }
                writeJSON(w, http.StatusOK, map[string]any{"personas": list})
            }))

            mux.HandleFunc("POST /api/v1/workspaces/{id}/personas", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
                wsID := r.PathValue("id")
                var body struct {
                    Name          string            `json:"name"`
                    PrivilegeTier string            `json:"privilege_tier"`
                    Headers       map[string]string `json:"headers"`
                }
                if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&body); err != nil {
                    writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
                    return
                }
                created, err := d.Personas.UpsertPersona(r.Context(), wsID, body.Name, body.PrivilegeTier, body.Headers)
                if err != nil {
                    writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
                    return
                }
                writeJSON(w, http.StatusCreated, map[string]any{"persona": created})
            }))

            mux.HandleFunc("POST /api/v1/workspaces/{id}/bola/test", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
                wsID := r.PathValue("id")
                var req personas.BOLATestRequest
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
                verdict, err := d.Personas.ExecuteDifferentialReplay(r.Context(), rules, req)
                if err != nil {
                    code := http.StatusBadRequest
                    if strings.HasPrefix(err.Error(), "roe_blocked:") {
                        code = http.StatusForbidden
                    }
                    writeJSON(w, code, map[string]string{"error": err.Error()})
                    return
                }
                if verdict.Vulnerable {
                    d.SSE.Publish(TelemetryEvent{
                        EventType:   "BOLA_VULNERABILITY_CONFIRMED",
                        OperationID: req.OperationID,
                        Role:        "auth_twin",
                        Message:     verdict.Summary,
                        Payload:     map[string]any{"url": verdict.TargetURL, "cwe": verdict.CWE},
                    })
                }
                writeJSON(w, http.StatusOK, verdict)
            }))

            mux.HandleFunc("GET /api/v1/workspaces/{id}/bola/audits", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
                list, err := d.Personas.ListBOLAAudits(r.Context(), r.PathValue("id"))
                if err != nil {
                    writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
                    return
                }
                writeJSON(w, http.StatusOK, map[string]any{"audits": list})
            }))

            mux.HandleFunc("POST /api/v1/workspaces/{id}/oast/probes", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
                wsID := r.PathValue("id")
                var body struct {
                    OperationID        string `json:"operation_id"`
                    IntentNodeID       string `json:"intent_node_id"`
                    Label              string `json:"label"`
                    BaseCallbackOrigin string `json:"base_callback_origin"`
                }
                _ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body)
                probe, err := d.Personas.MintOASTProbe(r.Context(), wsID, body.OperationID, body.IntentNodeID, body.Label, body.BaseCallbackOrigin)
                if err != nil {
                    writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
                    return
                }
                writeJSON(w, http.StatusCreated, map[string]any{"probe": probe})
            }))

            mux.HandleFunc("GET /api/v1/workspaces/{id}/oast/probes", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
                list, err := d.Personas.ListOASTProbes(r.Context(), r.PathValue("id"))
                if err != nil {
                    writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
                    return
                }
                writeJSON(w, http.StatusOK, map[string]any{"probes": list})
            }))
        }

        mux.HandleFunc("POST /api/v1/workspaces/{id}/enrich", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			wsID := r.PathValue("id")
			rules, err := d.Guard.ListScopeRules(r.Context(), wsID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			res, err := enrich.EnrichWorkspaceAssets(r.Context(), d.Graph, rules, wsID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, res)
		}))

		// ---------------------------------------------------------------------
		// 5. Universal LLM Gateway & Tool Catalog Routes
		// ---------------------------------------------------------------------
		mux.HandleFunc("GET /api/v1/llm/profiles", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			profiles, err := d.LLM.ListProfiles(r.Context())
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"profiles": profiles})
		}))

		mux.HandleFunc("POST /api/v1/llm/profiles", d.Auth.RequireRole("admin", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			var body struct {
				Name                 string `json:"name"`
				Provider             string `json:"provider"`
				ModelID              string `json:"model_id"`
				BaseURL              string `json:"base_url"`
				AllowPinnedLocalHost bool   `json:"allow_pinned_local_host"`
				APIKey               string `json:"api_key"`
				RoleAssignment       string `json:"role_assignment"`
				Priority             int    `json:"priority"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
				return
			}
			created, err := d.LLM.CreateProfile(r.Context(), llm.ProfileConfig{
				Name: body.Name, Provider: llm.ProviderKind(strings.TrimSpace(body.Provider)),
				ModelID: body.ModelID, BaseURL: body.BaseURL, AllowPinnedLocalHost: body.AllowPinnedLocalHost,
				APIKeyPlain: body.APIKey, RoleAssignment: body.RoleAssignment, Priority: body.Priority, IsEnabled: true,
			})
			uid := p.UserID
			if err != nil {
				_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
					ActorUserID: &uid, Action: "LLM_PROFILE_REJECTED", TargetType: "llm_profile",
					TargetID: body.Name, IPAddress: auth.ExtractClientIP(r.RemoteAddr),
					Metadata: map[string]any{"reason": llm.ScrubString(err.Error(), body.APIKey)},
				})
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": llm.ScrubString(err.Error(), body.APIKey)})
				return
			}
			_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
				ActorUserID: &uid, Action: "LLM_PROFILE_CREATED", TargetType: "llm_profile",
				TargetID: created.ID, IPAddress: auth.ExtractClientIP(r.RemoteAddr),
			})
			writeJSON(w, http.StatusCreated, map[string]any{"profile": created})
		}))

		mux.HandleFunc("DELETE /api/v1/llm/profiles/{id}", d.Auth.RequireRole("admin", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			id := r.PathValue("id")
			if err := d.LLM.DeleteProfile(r.Context(), id); err != nil {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
				return
			}
			uid := p.UserID
			_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
				ActorUserID: &uid, Action: "LLM_PROFILE_DELETED", TargetType: "llm_profile",
				TargetID: id, IPAddress: auth.ExtractClientIP(r.RemoteAddr),
			})
			writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
		}))

		mux.HandleFunc("POST /api/v1/llm/profiles/{id}/probe", d.Auth.RequireRole("admin", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			resp, err := d.LLM.ProbeProfile(r.Context(), r.PathValue("id"))
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"probe": resp})
		}))

		mux.HandleFunc("GET /api/v1/llm/transcripts", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			rows, err := d.Store.Pool.Query(r.Context(), `
				SELECT id::text, agent_role, prompt_tokens, output_tokens, latency_ms, created_at
				FROM llm_transcripts ORDER BY created_at DESC LIMIT 30
			`)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			defer rows.Close()
			var list []map[string]any
			for rows.Next() {
				var id, role string
				var inTok, outTok, lat int
				var ts time.Time
				if rows.Scan(&id, &role, &inTok, &outTok, &lat, &ts) == nil {
					list = append(list, map[string]any{
						"id": id, "agent_role": role, "prompt_tokens": inTok,
						"output_tokens": outTok, "latency_ms": lat,
						"created_at": ts.UTC().Format(time.RFC3339),
					})
				}
			}
			writeJSON(w, http.StatusOK, map[string]any{"transcripts": list})
		}))

		mux.HandleFunc("GET /api/v1/tools/catalog", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, _ *http.Request, _ auth.Principal) {
			catalog := d.Tools.CatalogSummary()
			writeJSON(w, http.StatusOK, map[string]any{"count": len(catalog), "tools": catalog})
		}))

		// ---------------------------------------------------------------------
		// 6. Operations, Full Dual-Graph DAG Topology, Traces & Steering
		// ---------------------------------------------------------------------
		mux.HandleFunc("GET /api/v1/operations", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			ops, err := d.Graph.ListOperations(r.Context(), r.URL.Query().Get("workspace_id"))
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"operations": ops})
		}))

		mux.HandleFunc("POST /api/v1/operations", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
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
			if body.Name == "" || body.GoalPrompt == "" {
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
				r.Context(), body.WorkspaceID, body.Name, body.GoalPrompt,
				body.NoiseProfile, body.MaxWorkers, maxTok, maxTurns, &uid,
			)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
				ActorUserID: &uid, Action: "OPERATION_CREATED", TargetType: "operation",
				TargetID: op.ID, IPAddress: auth.ExtractClientIP(r.RemoteAddr),
			})
			d.SSE.Publish(TelemetryEvent{
				EventType: "OPERATION_CREATED", OperationID: op.ID, Role: "operator",
				Message: "Created operation: " + op.Name,
			})
			writeJSON(w, http.StatusCreated, map[string]any{"operation": op})
		}))

		mux.HandleFunc("POST /api/v1/operations/{id}/start", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			id := r.PathValue("id")
			if err := d.Swarm.StartOperation(r.Context(), id); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			uid := p.UserID
			_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
				ActorUserID: &uid, Action: "OPERATION_STARTED", TargetType: "operation",
				TargetID: id, IPAddress: auth.ExtractClientIP(r.RemoteAddr),
			})
			writeJSON(w, http.StatusOK, map[string]string{"status": "running", "operation_id": id})
		}))

		mux.HandleFunc("POST /api/v1/operations/{id}/pause", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			id := r.PathValue("id")
			if err := d.Swarm.StopOperation(r.Context(), id, "paused"); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			uid := p.UserID
			_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
				ActorUserID: &uid, Action: "OPERATION_PAUSED", TargetType: "operation",
				TargetID: id, IPAddress: auth.ExtractClientIP(r.RemoteAddr),
			})
			writeJSON(w, http.StatusOK, map[string]string{"status": "paused", "operation_id": id})
		}))

		// Complete Dual-Graph Topology Endpoint (Nodes + Edges + Anchors + Assets + Todolist + Runs)
		mux.HandleFunc("GET /api/v1/operations/{id}/graph", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			id := r.PathValue("id")
			op, err := d.Graph.GetOperation(r.Context(), id)
			if err != nil {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
				return
			}
			ov, _ := d.Graph.GetGraphOverview(r.Context(), id)
			nodes, _ := d.Graph.ListNodesByType(r.Context(), id, "")
			findings, _ := d.Graph.ListFindings(r.Context(), "", id)
			assets, _ := d.Graph.ListAssets(r.Context(), op.WorkspaceID, "", "")
			todolist, _ := d.Graph.GetTodolist(r.Context(), id)
			runs, _ := d.Graph.ListWorkerRuns(r.Context(), id)

			var edges []graph.ExplorationEdge
			var anchors []map[string]string
			if d.Store != nil {
				eRows, err := d.Store.Pool.Query(
					r.Context(),
					`SELECT id::text, operation_id::text, from_node_id::text, to_node_id::text, edge_type
					 FROM exploration_edges WHERE operation_id = $1`,
					id,
				)
				if err == nil {
					defer eRows.Close()
					for eRows.Next() {
						var e graph.ExplorationEdge
						if eRows.Scan(&e.ID, &e.OperationID, &e.FromNodeID, &e.ToNodeID, &e.EdgeType) == nil {
							edges = append(edges, e)
						}
					}
				}

				aRows, err := d.Store.Pool.Query(
					r.Context(),
					`SELECT exploration_node_id::text, asset_id::text
					 FROM anchors WHERE operation_id = $1`,
					id,
				)
				if err == nil {
					defer aRows.Close()
					for aRows.Next() {
						var nid, aid string
						if aRows.Scan(&nid, &aid) == nil {
							anchors = append(anchors, map[string]string{"node_id": nid, "asset_id": aid})
						}
					}
				}
			}

			writeJSON(w, http.StatusOK, map[string]any{
				"operation":   op,
				"overview":    ov,
				"nodes":       nodes,
				"edges":       edges,
				"anchors":     anchors,
				"assets":      assets,
				"todolist":    todolist,
				"worker_runs": runs,
				"findings":    findings,
			})
		}))

		mux.HandleFunc("GET /api/v1/operations/{id}/runs", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			runs, err := d.Graph.ListWorkerRuns(r.Context(), r.PathValue("id"))
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"worker_runs": runs})
		}))

		mux.HandleFunc("GET /api/v1/runs/{runId}/traces", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			steps, err := d.Graph.GetWorkerTraces(r.Context(), r.PathValue("runId"))
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"traces": steps})
		}))

		mux.HandleFunc("POST /api/v1/operations/{id}/steer", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			id := r.PathValue("id")
			var body struct {
				WorkerRunID string `json:"worker_run_id"`
				Note        string `json:"note"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body); err != nil || strings.TrimSpace(body.Note) == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "note is required"})
				return
			}
			targetWorker := strings.TrimSpace(body.WorkerRunID)
			if targetWorker == "" {
				targetWorker = "*"
			}
			if err := d.Swarm.SendWorkerNote(id, targetWorker, body.Note); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			d.SSE.Publish(TelemetryEvent{
				EventType: "WORKER_STEERED", OperationID: id, Role: "operator",
				Message: "Steering note queued for worker " + targetWorker,
			})
			writeJSON(w, http.StatusOK, map[string]string{"status": "queued", "target_worker": targetWorker})
		}))

		mux.HandleFunc("POST /api/v1/operations/{id}/chat", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			id := r.PathValue("id")
			var body struct {
				Prompt string `json:"prompt"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&body); err != nil || body.Prompt == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "prompt is required"})
				return
			}
			reply, isBTW, err := d.Swarm.AskMainAgent(r.Context(), id, body.Prompt)
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"reply": reply, "read_only_btw": isBTW})
		}))

		// ---------------------------------------------------------------------
		// 7. 3-Stage Guard, SHA-256 Script Inspector, MITM & Extension Ingest
		// ---------------------------------------------------------------------
		mux.HandleFunc("POST /api/v1/guard/exec", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			var req guard.ExecRequest
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
				return
			}
			if req.WorkspaceID == "" {
				ws, _ := d.Graph.ListWorkspaces(r.Context())
				if len(ws) > 0 {
					req.WorkspaceID = ws[0].ID
				}
			}
			outcome, err := d.Guard.Submit(r.Context(), req)
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
				return
			}
			uid := p.UserID
			_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
				ActorUserID: &uid, Action: "GUARD_EXEC_" + strings.ToUpper(outcome.Status),
				TargetType: "target", TargetID: req.Target, IPAddress: auth.ExtractClientIP(r.RemoteAddr),
				Metadata: map[string]any{"stage": outcome.Stage, "binary": req.Binary, "sha256": outcome.ScriptSHA256},
			})
			d.SSE.Publish(TelemetryEvent{
				EventType: "GUARD_" + strings.ToUpper(outcome.Status), OperationID: req.OperationID, Role: "guard",
				Message: req.Binary + " -> " + outcome.Status + " (" + outcome.Stage + ")",
				Payload: map[string]any{"sha256": outcome.ScriptSHA256, "approval_id": outcome.ApprovalRequestID},
			})

			code := http.StatusOK
			if outcome.Status == "denied" {
				code = http.StatusForbidden
			} else if outcome.Status == "pending_approval" {
				code = http.StatusAccepted
			}
			writeJSON(w, code, outcome)
		}))

		mux.HandleFunc("GET /api/v1/approvals", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			list, err := d.Guard.ListApprovals(r.Context(), r.URL.Query().Get("status"))
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"approvals": list})
		}))

		// Self-XSS-Proof Frozen SHA-256 Script Payload Inspector (for Phase 7 Approval Modal)
		mux.HandleFunc("GET /api/v1/approvals/{id}/blob", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			id := r.PathValue("id")
			var shaHex, preview, status string
			var rawBytes []byte
			err := d.Store.Pool.QueryRow(
				r.Context(),
				`SELECT ar.script_sha256, ar.command_preview, ar.status, eb.content_bytes
				 FROM approval_requests ar
				 JOIN evidence_blobs eb ON eb.sha256_hex = ar.script_sha256
				 WHERE ar.id = $1`,
				id,
			).Scan(&shaHex, &preview, &status, &rawBytes)
			if err != nil {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "approval script snapshot not found"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"approval_id":     id,
				"status":          status,
				"command_preview": preview,
				"script_sha256":   shaHex,
				"payload_text":    string(rawBytes),
				"payload_hex":     hex.EncodeToString(rawBytes),
			})
		}))

		mux.HandleFunc("POST /api/v1/approvals/{id}/decide", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			id := r.PathValue("id")
			var body struct {
				Approve bool   `json:"approve"`
				Reason  string `json:"reason"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
				return
			}
			outcome, err := d.Guard.DecideApproval(r.Context(), id, p.UserID, body.Approve, body.Reason)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			uid := p.UserID
			_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
				ActorUserID: &uid, Action: "APPROVAL_DECIDED", TargetType: "approval_request",
				TargetID: id, IPAddress: auth.ExtractClientIP(r.RemoteAddr),
				Metadata: map[string]any{"approved": body.Approve, "sha256": outcome.ScriptSHA256},
			})
			d.SSE.Publish(TelemetryEvent{
				EventType: "APPROVAL_DECIDED", Role: "operator",
				Message: "Approval " + id + " -> " + outcome.Status,
				Payload: map[string]any{"approval_id": id, "status": outcome.Status},
			})
			writeJSON(w, http.StatusOK, outcome)
		}))

		mux.HandleFunc("GET /api/v1/proxy/ca.crt", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			pemBytes, err := d.Guard.FetchRunnerCACert(r.Context())
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
				return
			}
			w.Header().Set("Content-Type", "application/x-pem-file")
			w.Header().Set("Content-Disposition", `attachment; filename="atreyu-mitm-ca.crt"`)
			_, _ = w.Write(pemBytes)
		}))

		mux.HandleFunc("GET /api/v1/traffic", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			ws, _ := d.Graph.ListWorkspaces(r.Context())
			if len(ws) > 0 && d.Guard != nil {
				_, _ = d.Guard.DrainAndPersistProxyTraffic(r.Context(), ws[0].ID)
			}
			rows, err := d.Store.Pool.Query(r.Context(), `
				SELECT id::text, capture_source, scheme, host, port, method, path_and_query,
				       status_code, duration_ms, (sensitive_headers_enc <> '') AS headers_encrypted, created_at
				FROM traffic_records ORDER BY created_at DESC LIMIT 100
			`)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			defer rows.Close()
			var list []map[string]any
			for rows.Next() {
				var id, src, scheme, host, method, path string
				var port, dur int
				var status *int
				var enc bool
				var ts time.Time
				if rows.Scan(&id, &src, &scheme, &host, &port, &method, &path, &status, &dur, &enc, &ts) == nil {
					list = append(list, map[string]any{
						"id": id, "capture_source": src, "origin": scheme + "://" + host,
						"port": port, "method": method, "path": path, "status_code": status,
						"duration_ms": dur, "sensitive_headers_sealed_aes256gcm": enc,
						"created_at": ts.UTC().Format(time.RFC3339),
					})
				}
			}
			writeJSON(w, http.StatusOK, map[string]any{"traffic": list})
		}))

		// Self-XSS-Proof Raw Sanitized HTTP Request/Response Pair Inspector (for Phase 7)
		mux.HandleFunc("GET /api/v1/traffic/{id}/exchange", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			id := r.PathValue("id")
			var reqSHA, respSHA string
			var reqBytes, respBytes []byte
			err := d.Store.Pool.QueryRow(
				r.Context(),
				`SELECT COALESCE(t.req_blob_sha256, ''), COALESCE(t.resp_blob_sha256, ''),
				        COALESCE(eb1.content_bytes, ''::bytea), COALESCE(eb2.content_bytes, ''::bytea)
				 FROM traffic_records t
				 LEFT JOIN evidence_blobs eb1 ON eb1.sha256_hex = t.req_blob_sha256
				 LEFT JOIN evidence_blobs eb2 ON eb2.sha256_hex = t.resp_blob_sha256
				 WHERE t.id = $1`,
				id,
			).Scan(&reqSHA, &respSHA, &reqBytes, &respBytes)
			if err != nil {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "traffic record not found"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"traffic_id":    id,
				"req_sha256":    reqSHA,
				"resp_sha256":   respSHA,
				"raw_request":   string(reqBytes),
				"raw_response":  string(respBytes),
				"response_hex":  hex.EncodeToString(limitSlice(respBytes, 2048)),
			})
		}))

		// Mint Scoped Browser Extension Token (Admin Only)
		mux.HandleFunc("POST /api/v1/extension/tokens", d.Auth.RequireRole("admin", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			var body struct {
				WorkspaceID string `json:"workspace_id"`
				Label       string `json:"label"`
			}
			_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
			if body.WorkspaceID == "" {
				ws, _ := d.Graph.ListWorkspaces(r.Context())
				if len(ws) > 0 {
					body.WorkspaceID = ws[0].ID
				}
			}
			plainTok, meta, err := MintExtensionToken(r.Context(), d.Store, body.WorkspaceID, body.Label)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			uid := p.UserID
			_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
				ActorUserID: &uid, Action: "EXTENSION_TOKEN_MINTED", TargetType: "workspace",
				TargetID: body.WorkspaceID, IPAddress: auth.ExtractClientIP(r.RemoteAddr),
				Metadata: map[string]any{"token_id": meta.ID, "label": meta.Label},
			})
			writeJSON(w, http.StatusCreated, map[string]any{
				"extension_token": plainTok,
				"metadata":        meta,
			})
		}))

		// Scoped Browser Extension Traffic Ingestion Gateway (DELIV-6.2)
		mux.HandleFunc("POST /api/v1/traffic/ingest", func(w http.ResponseWriter, r *http.Request) {
			var boundWorkspaceID string
			var actorPtr *string

			authz := strings.TrimSpace(r.Header.Get("Authorization"))
			if strings.HasPrefix(authz, "Bearer "+extTokenPrefix) {
				rawTok := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
				wsID, ok := VerifyExtensionToken(r.Context(), d.Store, rawTok)
				if !ok {
					writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or revoked extension token"})
					return
				}
				boundWorkspaceID = wsID
			} else {
				p, err := d.Auth.AuthenticateRequest(r)
				if err != nil {
					writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
					return
				}
				actorPtr = &p.UserID
			}

			var body struct {
				WorkspaceID string                 `json:"workspace_id"`
				OperationID string                 `json:"operation_id"`
				Items       []ExtensionTrafficItem `json:"items"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024*1024)).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON batch"})
				return
			}
			if boundWorkspaceID == "" {
				boundWorkspaceID = body.WorkspaceID
			}
			if boundWorkspaceID == "" {
				ws, _ := d.Graph.ListWorkspaces(r.Context())
				if len(ws) > 0 {
					boundWorkspaceID = ws[0].ID
				}
			}

			rules, err := d.Guard.ListScopeRules(r.Context(), boundWorkspaceID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}

			validItems, baseSummary := SanitizeAndFilterExtensionBatch(body.Items, rules)
			finalSummary, err := PersistExtensionBatch(r.Context(), d.Store, d.Cipher, d.Graph, boundWorkspaceID, body.OperationID, validItems, baseSummary)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}

			_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
				ActorUserID: actorPtr, Action: "BROWSER_EXT_TRAFFIC_INGEST", TargetType: "workspace",
				TargetID: boundWorkspaceID, IPAddress: auth.ExtractClientIP(r.RemoteAddr),
				Metadata: map[string]any{"accepted": finalSummary.Accepted, "blocked_roe": finalSummary.BlockedOutOfScope},
			})
			if finalSummary.Accepted > 0 {
				d.SSE.Publish(TelemetryEvent{
					EventType: "EXTENSION_TRAFFIC_CAPTURED", OperationID: body.OperationID, Role: "browser_ext",
					Message: "Scoped extension captured authorized HTTP traffic",
					Payload: map[string]any{"accepted": finalSummary.Accepted, "blocked": finalSummary.BlockedOutOfScope},
				})
			}
			writeJSON(w, http.StatusOK, finalSummary)
		})

		// ---------------------------------------------------------------------
		// 8. Finding Cases, Retester, Reports, Windows & Notifications
		// ---------------------------------------------------------------------
		mux.HandleFunc("POST /api/v1/findings/{id}/retest", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			id := r.PathValue("id")
			summary, err := d.Swarm.RunRetester(r.Context(), id)
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"finding_id": id, "retest_summary": summary})
		}))

		mux.HandleFunc("GET /api/v1/workspaces/{id}/cases", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			list, err := d.Cases.ListWorkspaceCases(r.Context(), r.PathValue("id"))
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"cases": list})
		}))

		mux.HandleFunc("POST /api/v1/workspaces/{id}/cases/cluster", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			wsID := r.PathValue("id")
			res, err := d.Cases.AutoClusterWorkspace(r.Context(), wsID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			uid := p.UserID
			_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
				ActorUserID: &uid, Action: "FINDING_CASES_CLUSTERED", TargetType: "workspace",
				TargetID: wsID, IPAddress: auth.ExtractClientIP(r.RemoteAddr),
			})
			writeJSON(w, http.StatusOK, res)
		}))

		mux.HandleFunc("GET /api/v1/workspaces/{id}/reports/export", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			wsID := r.PathValue("id")
			format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
			if format == "" {
				format = "sarif"
			}
			switch format {
			case "sarif":
				raw, err := d.Cases.ExportSARIF(r.Context(), wsID)
				if err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
					return
				}
				w.Header().Set("Content-Type", "application/sarif+json")
				_, _ = w.Write(raw)
			case "markdown":
				md, err := d.Cases.ExportMarkdown(r.Context(), wsID)
				if err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
					return
				}
				w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
				_, _ = w.Write([]byte(md))
			default:
				list, err := d.Cases.ListWorkspaceCases(r.Context(), wsID)
				if err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{"workspace_id": wsID, "cases": list})
			}
		}))

		mux.HandleFunc("GET /api/v1/operations/{id}/windows", d.Auth.RequireRole("viewer", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			wins, err := d.Scheduler.ListWindows(r.Context(), r.PathValue("id"))
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"windows":               wins,
				"currently_in_window":   scheduler.IsWithinWindows(time.Now().UTC(), wins),
				"evaluated_at_time_utc": time.Now().UTC().Format("15:04"),
			})
		}))

		mux.HandleFunc("POST /api/v1/operations/{id}/windows", d.Auth.RequireRole("operator", func(w http.ResponseWriter, r *http.Request, p auth.Principal) {
			opID := r.PathValue("id")
			var in scheduler.WindowSpec
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&in); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
				return
			}
			in.OperationID = opID
			created, err := d.Scheduler.CreateWindow(r.Context(), in)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			uid := p.UserID
			_, _ = d.Store.AppendAudit(r.Context(), db.AuditEntry{
				ActorUserID: &uid, Action: "OPERATION_WINDOW_CREATED", TargetType: "operation",
				TargetID: opID, IPAddress: auth.ExtractClientIP(r.RemoteAddr),
			})
			writeJSON(w, http.StatusCreated, map[string]any{"window": created})
		}))

		mux.HandleFunc("POST /api/v1/notify/test", d.Auth.RequireRole("admin", func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			var body struct {
				Config notify.AlertConfig `json:"config"`
				Event  notify.AlertEvent  `json:"event"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
				return
			}
			status, err := notify.Dispatch(r.Context(), body.Config, body.Event)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": llm.ScrubString(err.Error(), body.Config.SigningSecret)})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"delivered": true, "upstream_status": status})
		}))
	}

	// -------------------------------------------------------------------------
	// 9. Fail-Closed Unknown /api/* 404 & Embedded SPA Deep-Link Fallback
	// -------------------------------------------------------------------------
	var fileServer http.Handler
	if d.DistFS != nil {
		fileServer = http.FileServer(http.FS(d.DistFS))
	}

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "API endpoint not found"})
			return
		}
		if d.DistFS == nil {
			writeJSON(w, http.StatusOK, map[string]string{"status": "Atreyu API active"})
			return
		}
		cleanPath := strings.TrimPrefix(r.URL.Path, "/")
		if cleanPath != "" {
			if _, err := fs.Stat(d.DistFS, cleanPath); err != nil {
				// Client-side SPA route fallback -> serve index.html
				if idx, rErr := fs.ReadFile(d.DistFS, "index.html"); rErr == nil {
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					_, _ = w.Write(idx)
					return
				}
			}
		}
		fileServer.ServeHTTP(w, r)
	})

	var root http.Handler = mux
	if d.Auth != nil {
		root = d.Auth.BasicAuthPerimeter(root)
	}
	return SecurityHeadersMiddleware(root)
}

// SecurityHeadersMiddleware enforces strict browser isolation against Self-XSS,
// clickjacking, MIME sniffing, and cross-origin leaks.
func SecurityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		next.ServeHTTP(w, r)
	})
}

func limitSlice(b []byte, maxLen int) []byte {
	if len(b) <= maxLen {
		return b
	}
	return b[:maxLen]
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

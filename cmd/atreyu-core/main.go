// Binary atreyu-core — Control Plane Composition Root (:8787) — Phase 14 (8 of 8 Complete)
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"atreyu/internal/auth"
	"atreyu/internal/cases"
	"atreyu/internal/chains"
	"atreyu/internal/config"
	"atreyu/internal/crypto"
	"atreyu/internal/db"
	"atreyu/internal/forge"
	"atreyu/internal/graph"
	"atreyu/internal/guard"
	"atreyu/internal/llm"
	"atreyu/internal/mtls"
	"atreyu/internal/personas"
	"atreyu/internal/runtime"
	"atreyu/internal/scheduler"
	"atreyu/internal/server"
	"atreyu/internal/tools"
	"atreyu/internal/webui"
	"atreyu/internal/whitebox"
)

type sandboxToolAdapter struct {
	pipeline *guard.Pipeline
}

func (a sandboxToolAdapter) ExecuteGuardedTool(
	ctx context.Context,
	workspaceID, operationID, workerRunID, target, binary string,
	args []string,
	scriptBody string,
) (any, error) {
	return a.pipeline.Submit(ctx, guard.ExecRequest{
		WorkspaceID: workspaceID,
		OperationID: operationID,
		WorkerRunID: workerRunID,
		Target:      target,
		Binary:      binary,
		Args:        args,
		ScriptBody:  scriptBody,
	})
}

type phase10ToolAdapter struct {
	svc   *personas.Service
	guard *guard.Pipeline
}

func (p phase10ToolAdapter) RunBOLATool(ctx context.Context, wsID, opID, targetURL, method, highID, lowID string) (any, error) {
	rules, err := p.guard.ListScopeRules(ctx, wsID)
	if err != nil {
		return nil, err
	}
	return p.svc.ExecuteDifferentialReplay(ctx, rules, personas.BOLATestRequest{
		WorkspaceID:   wsID,
		OperationID:   opID,
		TargetURL:     targetURL,
		Method:        method,
		HighPersonaID: highID,
		LowPersonaID:  lowID,
	})
}

func (p phase10ToolAdapter) MintOASTTool(ctx context.Context, wsID, opID, label string) (any, error) {
	return p.svc.MintOASTProbe(ctx, wsID, opID, "", label, "")
}

type phase11ToolAdapter struct {
	svc *chains.Service
}

func (p phase11ToolAdapter) SynthesizeKillChainsTool(ctx context.Context, wsID, opID string) (any, error) {
	return p.svc.SynthesizeKillChains(ctx, wsID, opID)
}

func (p phase11ToolAdapter) GenerateHypothesesTool(ctx context.Context, wsID, opID string) (any, error) {
	return p.svc.GenerateLogicHypotheses(ctx, wsID, opID)
}

type phase12ToolAdapter struct {
	svc   *forge.Service
	guard *guard.Pipeline
}

func (p phase12ToolAdapter) ForgeReplayTool(
	ctx context.Context,
	wsID, opID, targetURL, method string,
	headers map[string]string,
	body, baselineTrafficID string,
) (any, error) {
	rules, err := p.guard.ListScopeRules(ctx, wsID)
	if err != nil {
		return nil, err
	}
	return p.svc.SendAndDiff(ctx, rules, forge.ForgeReplayRequest{
		WorkspaceID:       wsID,
		OperationID:       opID,
		BaselineTrafficID: baselineTrafficID,
		TargetURL:         targetURL,
		Method:            method,
		Headers:           headers,
		Body:              body,
	})
}

func (p phase12ToolAdapter) ExportRegressionTool(ctx context.Context, wsID, caseID string) (any, error) {
	return p.svc.ExportRegressionSuite(ctx, wsID, caseID)
}

type phase14ToolAdapter struct {
	svc   *whitebox.Service
	guard *guard.Pipeline
}

func (p phase14ToolAdapter) AnalyzeSourceTool(ctx context.Context, wsID, opID, baseOrigin, filename, content string) (any, error) {
	rules, err := p.guard.ListScopeRules(ctx, wsID)
	if err != nil {
		return nil, err
	}
	return p.svc.AnalyzeAndFuse(ctx, rules, whitebox.AnalyzeRequest{
		WorkspaceID: wsID,
		OperationID: opID,
		BaseOrigin:  baseOrigin,
		Files:       []whitebox.SourceFile{{Filename: filename, Content: content}},
	})
}

func (p phase14ToolAdapter) ListWhiteboxScansTool(ctx context.Context, wsID string) (any, error) {
	return p.svc.ListScans(ctx, wsID)
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	if os.Getuid() == 0 || os.Geteuid() == 0 {
		logger.Error("SECURITY VIOLATION: atreyu-core refuses to run as UID 0 (root)")
		os.Exit(1)
	}

	cfg, err := config.Load()
	if err != nil {
		logger.Error("configuration validation failed", "error", err)
		os.Exit(1)
	}

	envelopeCipher, err := crypto.NewEnvelopeCipher(cfg.MasterKey)
	if err != nil || envelopeCipher.SelfTest() != nil {
		logger.Error("envelope cipher initialization or KAT self-test failed", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		logger.Error("database initialization & migration failed", "error", err)
		os.Exit(1)
	}
	defer store.Close()

	clientTLS, err := mtls.LoadClientTLSConfig(mtls.DefaultPaths(cfg.PKIDir, "core"), "atreyu-runner")
	if err != nil {
		logger.Error("failed to load core mTLS 1.3 client credentials", "error", err)
		os.Exit(1)
	}
	mtlsHTTPClient := &http.Client{
		Timeout: 45 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:     clientTLS,
			MaxIdleConnsPerHost: 6,
		},
	}

	sseHub := server.NewSSEHub()
	runnerBaseURL := strings.TrimSuffix(cfg.RunnerPingURL, "/v1/ping")

	authSvc := auth.NewService(store, cfg.BootstrapToken, cfg.BasicAuthUser, cfg.BasicAuthPass)
	authLimiter := auth.NewSlidingRateLimiter(15, time.Minute)
	llmGateway := llm.NewGateway(store, envelopeCipher, cfg.DefaultIntentTurns)
	graphRepo := graph.NewPostgresRepo(store)
	guardPipeline := guard.NewPipeline(store, envelopeCipher, llmGateway, mtlsHTTPClient, runnerBaseURL)
	casesSvc := cases.NewService(graphRepo, store)
	personasSvc := personas.NewService(store, envelopeCipher, cfg.MasterKey, mtlsHTTPClient, runnerBaseURL)
	chainsSvc := chains.NewService(store, graphRepo, llmGateway)
	forgeSvc := forge.NewService(store, envelopeCipher, graphRepo, casesSvc)
	whiteboxSvc := whitebox.NewService(store, graphRepo)

	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if hits, _ := personasSvc.PollAndCorrelateOAST(ctx); len(hits) > 0 {
					for _, h := range hits {
						sseHub.Publish(server.TelemetryEvent{
							EventType:   "OAST_CALLBACK_VERIFIED",
							OperationID: h.OperationID,
							Role:        "echopost",
							Message:     "Verified out-of-band callback for " + h.Label,
							Payload:     map[string]any{"probe_id": h.ID, "hit_count": h.HitCount},
						})
					}
				}
			}
		}
	}()

	toolRegistry := tools.NewRegistry(graphRepo)
	toolRegistry.RegisterSandboxTools(sandboxToolAdapter{pipeline: guardPipeline})
	toolRegistry.RegisterPhase10Tools(phase10ToolAdapter{svc: personasSvc, guard: guardPipeline})
	toolRegistry.RegisterPhase11Tools(phase11ToolAdapter{svc: chainsSvc})
	toolRegistry.RegisterPhase12Tools(phase12ToolAdapter{svc: forgeSvc, guard: guardPipeline})
	toolRegistry.RegisterPhase14Tools(phase14ToolAdapter{svc: whiteboxSvc, guard: guardPipeline})

	swarmEngine := runtime.NewEngine(graphRepo, toolRegistry, llmGateway, runtime.EngineOptions{
		DebounceWindow:  800 * time.Millisecond,
		WorkerTimeout:   20 * time.Minute,
		IntentTokBudget: cfg.DefaultIntentTokens,
		MaxAgentSteps:   cfg.DefaultIntentTurns,
		EventSink: func(ev runtime.SwarmEvent) {
			logger.Info("swarm_event", "op_id", ev.OperationID, "type", ev.EventType, "role", ev.Role, "msg", ev.Message)
			sseHub.Publish(server.TelemetryEvent{
				EventType:   ev.EventType,
				OperationID: ev.OperationID,
				Role:        ev.Role,
				Message:     ev.Message,
				Payload:     ev.Payload,
				Timestamp:   ev.Timestamp.UTC().Format(time.RFC3339),
			})
		},
	})
	defer swarmEngine.Shutdown()

	windowScheduler := scheduler.NewService(store, swarmEngine)
	windowScheduler.StartSupervisor(ctx, 20*time.Second)

	distFS, err := webui.DistFS()
	if err != nil {
		logger.Error("failed to mount embedded SPA filesystem", "error", err)
		os.Exit(1)
	}

	httpHandler := server.NewV2Handler(server.Deps{
		Cfg:           cfg,
		Store:         store,
		Cipher:        envelopeCipher,
		Auth:          authSvc,
		AuthLimiter:   authLimiter,
		LLM:           llmGateway,
		Graph:         graphRepo,
		Tools:         toolRegistry,
		Swarm:         swarmEngine,
		Guard:         guardPipeline,
		Cases:         casesSvc,
		Personas:      personasSvc,
		Scheduler:     windowScheduler,
		SSE:           sseHub,
		MTLSClient:    mtlsHTTPClient,
		RunnerPingURL: cfg.RunnerPingURL,
		DistFS:        distFS,
	}, chainsSvc, forgeSvc, whiteboxSvc)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           httpHandler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      130 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		logger.Info("atreyu-core Phase 14 (8/8 Complete) listening", "addr", cfg.ListenAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("atreyu-core HTTP server error", "error", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down atreyu-core cleanly")
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
}

package chains

import (
	"context"
	"encoding/base64"
	"testing"

	"atreyu/internal/graph"
	"atreyu/internal/guard"
	"atreyu/internal/llm"
)

type mockFrontierCompleter struct{}

func (m mockFrontierCompleter) Complete(_ context.Context, req llm.CompletionRequest) (*llm.CompletionResponse, llm.BudgetState, error) {
	if req.ResponseSchema == nil || !req.ResponseSchema.Strict {
		panic("expected strict ResponseJSONSchema on Frontier OpenAI call")
	}
	if req.ResponseSchema.Name == "vision_surface_extraction" {
		return &llm.CompletionResponse{
			ReasoningEffort: "high",
			Content:         `{"candidate_urls":["http://host.docker.internal:3000/api/v2/vault","https://out-of-scope.mil/secret"],"architecture_notes":["Internal vault API behind gateway"]}`,
		}, llm.BudgetOK, nil
	}
	return &llm.CompletionResponse{
		ReasoningEffort: "high",
		Content:         `{"chains":[{"title":"AI-Correlated Token-to-SQLi Takeover","severity":"critical","composite_score":9.7,"narrative_md":"Chained unsigned JWT into SQLi endpoint.","steps":[{"stage":1,"phase_name":"Token Forgery","node_or_finding":"CWE-347 Unsigned JWT","mitre_technique":"T1550","owasp_category":"A07:2021","evidence_note":"alg=none"},{"stage":2,"phase_name":"Data Exfil","node_or_finding":"CWE-89 SQLi","mitre_technique":"T1190","owasp_category":"A03:2021","evidence_note":"verified"}]}]}`,
	}, llm.BudgetOK, nil
}

func TestKillChainSynthesisHypothesesAndVisionROEFilter(t *testing.T) {
	repo := graph.NewMemoryRepo()
	op, _ := repo.CreateOperation(context.Background(), "ws-default", "Chain Op", "Synthesize", "quiet", 2, 100000, 20, nil)

	port := 3000
	_, _ = repo.UpsertAssets(context.Background(), "ws-default", []graph.AssetInput{
		{AssetType: "endpoint", CanonicalValue: "http://host.docker.internal:3000/api/users/1", Host: "host.docker.internal", Port: &port},
		{AssetType: "endpoint", CanonicalValue: "http://host.docker.internal:3000/admin/export", Host: "host.docker.internal", Port: &port},
	})
	_, _ = repo.ReportFinding(context.Background(), graph.FindingInput{
		WorkspaceID: "ws-default", OperationID: op.ID,
		Title: "CWE-347 Unsigned JWT ('alg: none')", Severity: "critical", ProofMarkdown: "alg=none",
	})
	_, _ = repo.ReportFinding(context.Background(), graph.FindingInput{
		WorkspaceID: "ws-default", OperationID: op.ID,
		Title: "CWE-89 SQL Injection on /api/users/1", Severity: "high", ProofMarkdown: "SQLite error",
	})

	// 1. Test Zero-LLM deterministic mode first
	zeroLLMSvc := NewService(nil, repo, nil)
	detChains, err := zeroLLMSvc.SynthesizeKillChains(context.Background(), "ws-default", op.ID)
	if err != nil || len(detChains) != 1 || len(detChains[0].Steps) < 2 {
		t.Fatalf("expected deterministic multi-hop chain, got %+v err=%v", detChains, err)
	}

	hyps, err := zeroLLMSvc.GenerateLogicHypotheses(context.Background(), "ws-default", op.ID)
	if err != nil || len(hyps) < 2 {
		t.Fatalf("expected >=2 business-logic hypotheses, got %+v err=%v", hyps, err)
	}

	// 2. Test Hybrid Frontier OpenAI mode + Vision ROE filter
	aiSvc := NewService(nil, repo, mockFrontierCompleter{})
	hybridChains, err := aiSvc.SynthesizeKillChains(context.Background(), "ws-default", op.ID)
	if err != nil || len(hybridChains) < 2 || hybridChains[0].SourceMode != "frontier_openai_hybrid" {
		t.Fatalf("expected frontier_openai_hybrid chain first, got %+v err=%v", hybridChains, err)
	}

	onePxPNG := "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A})
	rules := []guard.ScopeRule{{RuleEffect: "allow", TargetKind: "host_port", Pattern: "host.docker.internal:3000"}}
	vRes, err := aiSvc.ExtractSurfaceFromDiagram(context.Background(), rules, "ws-default", op.ID, onePxPNG, "System diagram")
	if err != nil {
		t.Fatalf("ExtractSurfaceFromDiagram: %v", err)
	}
	if len(vRes.AcceptedEndpoints) != 1 || len(vRes.SkippedOutOfScope) != 1 {
		t.Fatalf("expected 1 ROE-accepted URL and 1 blocked .mil URL, got %+v", vRes)
	}
}

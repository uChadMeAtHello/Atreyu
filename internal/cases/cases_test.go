package cases

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"atreyu/internal/graph"
)

func TestCVSS31CalculatorAndRootCauseClusteringAndRedactedSARIF(t *testing.T) {
	// 1. Verify FIRST.org CVSS 3.1 critical SQLi vector (9.8 Critical)
	score, sev, err := CalculateCVSS31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	if err != nil || score != 9.8 || sev != "critical" {
		t.Fatalf("expected 9.8 critical, got score=%.1f sev=%s err=%v", score, sev, err)
	}

	// 2. Seed two SQLi findings on different endpoints containing a sensitive Bearer token
	repo := graph.NewMemoryRepo()
	op, _ := repo.CreateOperation(context.Background(), "ws-default", "Audit", "Test", "quiet", 2, 100000, 20, nil)

	_, _ = repo.ReportFinding(context.Background(), graph.FindingInput{
		WorkspaceID:   "ws-default",
		OperationID:   op.ID,
		Title:         "SQL Injection on /rest/products/search",
		Severity:      "critical",
		ProofMarkdown: "Used Authorization: Bearer supersecretjwt12345678 to confirm SQLi",
	})
	_, _ = repo.ReportFinding(context.Background(), graph.FindingInput{
		WorkspaceID:   "ws-default",
		OperationID:   op.ID,
		Title:         "SQL Injection on /rest/users/login",
		Severity:      "critical",
		ProofMarkdown: "Parameter bypass confirmed",
	})

	svc := NewService(repo, nil)
	clustered, err := svc.AutoClusterWorkspace(context.Background(), "ws-default")
	if err != nil {
		t.Fatalf("AutoClusterWorkspace: %v", err)
	}
	if clustered.CasesCreatedOrUpdated != 1 || clustered.FindingsGrouped != 2 {
		t.Fatalf("expected 2 SQLi endpoints deduplicated into 1 Finding Case, got %+v", clustered)
	}

	// 3. Verify SARIF v2.1.0 validity AND secret redaction!
	sarifBytes, err := svc.ExportSARIF(context.Background(), "ws-default")
	if err != nil || !json.Valid(sarifBytes) {
		t.Fatalf("ExportSARIF invalid JSON: %v", err)
	}
	sarifText := string(sarifBytes)
	if strings.Contains(sarifText, "supersecretjwt12345678") {
		t.Fatal("SECURITY FAILURE: SARIF export leaked unredacted Bearer token!")
	}
	if !strings.Contains(sarifText, `"version": "2.1.0"`) || !strings.Contains(sarifText, "CWE-89") {
		t.Fatalf("missing SARIF 2.1.0 metadata or CWE-89 rule: %s", sarifText)
	}

	md, err := svc.ExportMarkdown(context.Background(), "ws-default")
	if err != nil || strings.Contains(md, "supersecretjwt12345678") {
		t.Fatalf("Markdown export failed or leaked token: %v", err)
	}
}

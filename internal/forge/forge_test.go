package forge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"atreyu/internal/graph"
	"atreyu/internal/guard"
)

func TestPacketForgeReplayLineDiffROEBlockAndBarrierBurst(t *testing.T) {
	var redeemed atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/profile" {
			if r.Header.Get("X-Role-Override") == "admin" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("{\n  \"user\": \"commander\",\n  \"is_admin\": true\n}"))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{\n  \"user\": \"commander\",\n  \"is_admin\": false\n}"))
			return
		}
		if r.URL.Path == "/api/coupon/redeem" {
			// Simulate sloppy race window allowing first 2 concurrent calls to succeed!
			n := redeemed.Add(1)
			if n <= 2 {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"redeemed":true}`))
				return
			}
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"already_redeemed"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	rules := []guard.ScopeRule{{RuleEffect: "allow", TargetKind: "host_port", Pattern: u.Host}}
	svc := NewService(nil, nil, nil, nil)

	// 1. Out-of-scope target MUST be blocked by ROE before dialing!
	if _, err := svc.SendAndDiff(context.Background(), rules, ForgeReplayRequest{
		TargetURL: "https://unauthorized.mil/api/profile",
		Method:    "GET",
	}); err == nil {
		t.Fatal("expected ROE block on .mil target")
	}

	// 2. Valid Packet Forge replay computes exact added/removed JSON diff lines & scrubs Cookie!
	res, err := svc.SendAndDiff(context.Background(), rules, ForgeReplayRequest{
		TargetURL:      srv.URL + "/api/profile",
		Method:         "GET",
		BaselineStatus: 200,
		BaselineBody:   "{\n  \"user\": \"commander\",\n  \"is_admin\": false\n}",
		Headers: map[string]string{
			"X-Role-Override": "admin",
			"Cookie":          "session=super_secret_cookie_val",
		},
	})
	if err != nil {
		t.Fatalf("SendAndDiff failed: %v", err)
	}
	if strings.Contains(res.SanitizedRequest, "super_secret_cookie_val") {
		t.Fatal("SECURITY FAILURE: SanitizedRequest leaked raw Cookie value!")
	}
	foundAdded := false
	for _, dl := range res.DiffLines {
		if dl.Kind == "added" && strings.Contains(dl.Text, `"is_admin": true`) {
			foundAdded = true
		}
	}
	if !foundAdded {
		t.Fatalf("expected diff to highlight added '\"is_admin\": true' line, got %+v", res.DiffLines)
	}

	// 3. Bounded barrier burst detects the simulated 2-of-4 coupon race window!
	cRes, err := RunBarrierConsistencyBurst(context.Background(), ConcurrencyCheckRequest{
		TargetURL: srv.URL + "/api/coupon/redeem",
		Method:    "POST",
		Count:     4,
	})
	if err != nil {
		t.Fatalf("RunBarrierConsistencyBurst: %v", err)
	}
	if !cRes.InconsistentStateDetected || cRes.Success2xxCount != 2 {
		t.Fatalf("expected race inconsistency detected (2x 200 + 2x 409), got %+v", cRes)
	}
}

func TestRegressionScriptExporterScrubbingAndQuoteEscaping(t *testing.T) {
	bundle := BuildRegressionScripts([]graph.FindingCaseDetail{{
		Case: graph.FindingCaseRecord{
			ID:       "case-1",
			Title:    "BOLA Exposure with sk-1234567890abcdefghijklmnop",
			CWEID:    "CWE-639",
			Severity: "high",
		},
		Findings: []graph.FindingRecord{{
			Title:         "Invoice BOLA",
			ProofMarkdown: "Verified on http://host.docker.internal:3001/api/invoices/1'injetest",
		}},
	}}, nil)

	if bundle.CaseCount != 1 {
		t.Fatalf("expected 1 case in bundle, got %d", bundle.CaseCount)
	}
	if strings.Contains(bundle.PowerShellSuite, "sk-1234567890") || strings.Contains(bundle.POSIXShellSuite, "sk-1234567890") {
		t.Fatal("SECURITY FAILURE: regression script leaked unredacted API key!")
	}
	if !strings.Contains(bundle.PowerShellSuite, "1''injetest") {
		t.Fatalf("expected PowerShell single-quote escaping (''), got:\n%s", bundle.PowerShellSuite)
	}
}

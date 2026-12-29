package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSSRFDialerBlocksPrivateAndMetadata(t *testing.T) {
	blockedCases := []struct {
		url        string
		allowLocal bool
	}{
		{"http://api.openai.com/v1", false},            // Plain HTTP blocked on public providers
		{"https://127.0.0.1:8788/v1", false},           // Loopback blocked by default
		{"https://10.0.0.15:443/v1", false},            // RFC1918 blocked by default
		{"https://169.254.169.254/latest/meta", false}, // Cloud IMDS blocked
		{"http://169.254.169.254/latest/meta", true},   // Cloud IMDS STILL blocked even with allowLocal=true!
		{"http://0.0.0.0:11434/v1", true},              // Unspecified 0.0.0.0 ALWAYS blocked
	}

	for _, tc := range blockedCases {
		if _, err := ValidateBaseURL(tc.url, tc.allowLocal); err == nil {
			t.Fatalf("expected SSRF firewall to block %s (allowLocal=%v), but succeeded", tc.url, tc.allowLocal)
		}
	}
}

func TestPinnedLocalPortLockAllowsExactPortAndBlocksSiblingPort(t *testing.T) {
	// Spin up two localhost mock servers simulating Ollama (:portA) and an off-limits service (:portB).
	allowedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"content":"READY"}}],"usage":{"prompt_tokens":4,"completion_tokens":1,"total_tokens":5}}`))
	}))
	defer allowedSrv.Close()

	forbiddenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer forbiddenSrv.Close()

	// 1. Default client (allowLocal=false) MUST block allowedSrv because it sits on 127.0.0.1.
	if _, err := NewHardenedHTTPClient(allowedSrv.URL+"/v1", false, 5*time.Second); err == nil {
		t.Fatal("expected allowLocal=false to reject 127.0.0.1")
	}

	// 2. Pinned client for allowedSrv MUST succeed on allowedSrv...
	client, err := NewHardenedHTTPClient(allowedSrv.URL+"/v1", true, 5*time.Second)
	if err != nil {
		t.Fatalf("NewHardenedHTTPClient pinned: %v", err)
	}
	prof := ProfileConfig{
		ID:                   "local-1",
		Name:                 "Local Ollama",
		Provider:             ProviderLocalOpenAI,
		ModelID:              "llama3.2",
		BaseURL:              allowedSrv.URL + "/v1",
		AllowPinnedLocalHost: true,
	}
	resp, err := Dispatch(context.Background(), client, prof, CompletionRequest{
		AgentRole: "worker",
		Messages:  []Message{{Role: RoleUser, Content: "ping"}},
	})
	if err != nil || resp.Content != "READY" {
		t.Fatalf("expected READY from pinned local model, got resp=%+v err=%v", resp, err)
	}

	// 3. ...and that SAME client MUST reject dialing forbiddenSrv on a different localhost port!
	req, _ := http.NewRequest(http.MethodGet, forbiddenSrv.URL, nil)
	if _, err := client.Do(req); err == nil {
		t.Fatal("expected pinned local client to block sibling port on 127.0.0.1")
	}
}

func TestSecretScrubberRedactsCredentials(t *testing.T) {
	raw := `Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret and key sk-proj-1234567890abcdefXYZ plus custom my-secret-pass`
	got := ScrubString(raw, "my-secret-pass")
	if strings.Contains(got, "eyJhbGci") || strings.Contains(got, "sk-proj-") || strings.Contains(got, "my-secret-pass") {
		t.Fatalf("scrubber leaked credential material: %s", got)
	}

	blob := ScrubJSON(map[string]string{"api_key": "super-secret-value"})
	var check map[string]string
	if err := json.Unmarshal(blob, &check); err != nil || check["api_key"] != "[REDACTED]" {
		t.Fatalf("ScrubJSON failed: %s", string(blob))
	}
}

func TestBudgetEvaluateWrapUpAndExhaustion(t *testing.T) {
	if st := EvaluateBudget(50000, 300000, 5, 50); st != BudgetOK {
		t.Fatalf("expected BudgetOK, got %s", st)
	}
	// 285,000 / 300,000 leaves 15,000 (< 20,000 reserve) -> WrapUpRequired
	if st := EvaluateBudget(285000, 300000, 10, 50); st != BudgetWrapUpRequired {
		t.Fatalf("expected BudgetWrapUpRequired on token reserve, got %s", st)
	}
	// 48 / 50 turns leaves 2 turns -> WrapUpRequired
	if st := EvaluateBudget(10000, 300000, 48, 50); st != BudgetWrapUpRequired {
		t.Fatalf("expected BudgetWrapUpRequired on turn reserve, got %s", st)
	}
	if st := EvaluateBudget(300000, 300000, 10, 50); st != BudgetExhausted {
		t.Fatalf("expected BudgetExhausted, got %s", st)
	}
}

func TestFailoverPoolAndCircuitBreaker(t *testing.T) {
	var primaryCalls atomic.Int32
	gw := &Gateway{
		breakers: make(map[string]breakerStatus),
		dispatchFn: func(_ context.Context, p ProfileConfig, _ CompletionRequest) (*CompletionResponse, error) {
			if p.ID == "primary" {
				primaryCalls.Add(1)
				return nil, &ProviderError{StatusCode: http.StatusTooManyRequests, Message: "rate limit exceeded"}
			}
			return &CompletionResponse{
				ProfileID:   p.ID,
				ProfileName: p.Name,
				Content:     "Fallback succeeded",
				Usage:       Usage{InputTokens: 10, OutputTokens: 5, TotalTokens: 15},
			}, nil
		},
	}

	candidates := []ProfileConfig{
		{ID: "primary", Name: "Primary-Cloud", Provider: ProviderOpenAI},
		{ID: "backup", Name: "Backup-Local", Provider: ProviderLocalOpenAI},
	}

	for i := 0; i < circuitFailureThreshold; i++ {
		resp, _, err := gw.completeWithCandidates(context.Background(), candidates, CompletionRequest{AgentRole: "planner"}, BudgetOK)
		if err != nil || resp.ProfileID != "backup" {
			t.Fatalf("iter %d: expected backup failover, got resp=%+v err=%v", i, resp, err)
		}
	}

	if !gw.isCircuitOpen("primary") {
		t.Fatal("expected primary circuit breaker to trip open after 3 consecutive failures")
	}

	// Next call MUST skip primary completely without invoking primary's transport!
	before := primaryCalls.Load()
	resp, _, err := gw.completeWithCandidates(context.Background(), candidates, CompletionRequest{AgentRole: "planner"}, BudgetOK)
	if err != nil || resp.ProfileID != "backup" || primaryCalls.Load() != before {
		t.Fatalf("expected open circuit to short-circuit primary calls (before=%d after=%d)", before, primaryCalls.Load())
	}
}

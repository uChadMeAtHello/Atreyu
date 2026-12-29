package server

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"atreyu/internal/guard"
)

func TestSSEHubNonBlockingUnderSlowClientAndLiveStream(t *testing.T) {
	hub := NewSSEHub()

	// 1. Register a stalled subscriber that NEVER reads from its channel
	_, _, unsubSlow, err := hub.Subscribe("")
	if err != nil {
		t.Fatalf("Subscribe slow: %v", err)
	}
	defer unsubSlow()

	// Flood 250 events (> 64 buffer size) -> MUST complete immediately without deadlocking!
	done := make(chan struct{})
	go func() {
		for i := 0; i < 250; i++ {
			hub.Publish(TelemetryEvent{
				EventType:   "SWARM_HEARTBEAT",
				OperationID: "op-1",
				Message:     "tick",
			})
		}
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("DoS FAILURE: slow SSE subscriber blocked backend Publish!")
	}

	// 2. Verify live HTTP SSE streaming delivers replay + real-time frames
	srv := httptest.NewServer(http.HandlerFunc(hub.ServeStream))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"?operation_id=op-1", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("SSE HTTP connect failed: %v", err)
	}
	defer resp.Body.Close()

	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream, got %q", ct)
	}

	reader := bufio.NewReader(resp.Body)
	foundEvent := false
	for i := 0; i < 15; i++ {
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		if strings.HasPrefix(line, "event: SWARM_HEARTBEAT") {
			foundEvent = true
			break
		}
	}
	if !foundEvent {
		t.Fatal("did not receive SWARM_HEARTBEAT frame over live HTTP SSE stream")
	}
}

func TestExtensionBatchROEEnforcementAndHeaderScrubbing(t *testing.T) {
	rules := []guard.ScopeRule{
		{RuleEffect: "deny", TargetKind: "wildcard", Pattern: "*.mil"},
		{RuleEffect: "allow", TargetKind: "host_port", Pattern: "host.docker.internal:3000"},
	}

	batch := []ExtensionTrafficItem{
		{
			URL:        "http://host.docker.internal:3000/rest/basket/1",
			Method:     "GET",
			StatusCode: 200,
			RequestHeaders: map[string]string{
				"Cookie":     "token=supersecretcookie999",
				"User-Agent": "Mozilla/5.0",
			},
		},
		{
			// Out-of-scope sibling port on Windows host -> MUST be rejected!
			URL:        "http://host.docker.internal:445/smb",
			Method:     "GET",
			StatusCode: 200,
		},
		{
			// Sovereign .mil tab open in browser -> MUST be rejected!
			URL:        "https://login.defense.mil/",
			Method:     "GET",
			StatusCode: 200,
		},
	}

	valid, summary := SanitizeAndFilterExtensionBatch(batch, rules)
	if summary.Accepted != 1 || summary.BlockedOutOfScope != 2 || len(valid) != 1 {
		t.Fatalf("expected 1 accepted & 2 ROE-blocked items, got summary=%+v", summary)
	}
	if strings.Contains(string(valid[0].reqBytes), "supersecretcookie999") {
		t.Fatal("SECURITY FAILURE: extension wire dump leaked raw Cookie instead of [ENCRYPTED_AT_REST]")
	}
	if valid[0].sensitiveHeaders["req.cookie"] != "token=supersecretcookie999" {
		t.Fatal("expected Cookie to be extracted into sensitiveHeaders map for AES-256-GCM sealing")
	}
}

func TestCSPHeadersAndFailClosedUnknownAPIRoute(t *testing.T) {
	h := NewHandler(Deps{})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/does-not-exist", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected HTTP 404 on unknown /api/* route, got %d", rec.Code)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("missing strict CSP header: %q", csp)
	}
}

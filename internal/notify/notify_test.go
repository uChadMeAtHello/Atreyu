package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHMACWebhookSigningAndSSRFBlocking(t *testing.T) {
	// 1. Metadata SSRF URL MUST be blocked on webhook dispatch!
	_, err := Dispatch(context.Background(), AlertConfig{
		Channel:          ChannelWebhookHMAC,
		WebhookURL:       "http://169.254.169.254/latest/meta-data",
		AllowPinnedLocal: true,
	}, AlertEvent{Title: "Test", Severity: "high"})
	if err == nil {
		t.Fatal("expected SSRF firewall to block 169.254.169.254 webhook")
	}

	// 2. Verify HMAC-SHA256 signature header against local pinned receiver
	secret := "atreyu-hmac-test-secret"
	var gotSig string
	var gotBody []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Atreyu-Signature-256")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	code, err := Dispatch(context.Background(), AlertConfig{
		Channel:          ChannelWebhookHMAC,
		WebhookURL:       srv.URL + "/hook",
		SigningSecret:    secret,
		AllowPinnedLocal: true,
	}, AlertEvent{Title: "SQLi Confirmed", Severity: "critical", WorkspaceID: "ws-1", Summary: "Verified on /rest/products"})
	if err != nil || code != http.StatusAccepted {
		t.Fatalf("expected HTTP 202, got code=%d err=%v", code, err)
	}

	expectedSig := ComputeHMACSignature(secret, gotBody)
	if gotSig == "" || gotSig != expectedSig {
		t.Fatalf("HMAC mismatch: got %q want %q", gotSig, expectedSig)
	}
}

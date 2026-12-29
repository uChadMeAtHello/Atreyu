package oast

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEchoPostHMACTokenAndReceiverDrain(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	tok, err := MintToken(key)
	if err != nil {
		t.Fatalf("MintToken: %v", err)
	}
	if !VerifyToken(key, tok) {
		t.Fatalf("VerifyToken rejected valid token %s", tok)
	}
	if VerifyToken(key, tok[:len(tok)-1]+"0") && !strings.HasSuffix(tok, "0") {
		t.Fatal("VerifyToken accepted tampered HMAC")
	}

	rec := NewReceiver()
	srv := httptest.NewServer(rec)
	defer srv.Close()

	// 1. Random noise scan without valid /c/<token> format MUST be ignored
	respNoise, err := http.Get(srv.URL + "/favicon.ico")
	if err != nil {
		t.Fatalf("noise req: %v", err)
	}
	respNoise.Body.Close()
	if got := rec.Drain(10); len(got) != 0 {
		t.Fatalf("expected 0 hits from noise scan, got %d", len(got))
	}

	// 2. Valid correlation callback MUST be captured and drained cleanly
	respHit, err := http.Post(srv.URL+"/c/"+tok+"/ssrf", "text/plain", strings.NewReader("internal-worker-ping"))
	if err != nil {
		t.Fatalf("callback post: %v", err)
	}
	respHit.Body.Close()

	hits := rec.Drain(10)
	if len(hits) != 1 || hits[0].Token != tok || hits[0].BodyPreview != "internal-worker-ping" {
		t.Fatalf("unexpected drained hits: %+v", hits)
	}
}

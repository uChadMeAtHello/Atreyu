package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCVE2026138591CrossHostKeepAliveIsolationAndPortLock(t *testing.T) {
	var hostASawHostBCreds atomic.Bool

	// Target A: authorized server 1
	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Authorization"), "SECRET_FOR_HOST_B") {
			hostASawHostBCreds.Store(true)
		}
		_, _ = w.Write([]byte("ORIGIN_A"))
	}))
	defer srvA.Close()

	// Target B: authorized server 2
	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer SECRET_FOR_HOST_B" {
			http.Error(w, "missing B auth", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("ORIGIN_B"))
	}))
	defer srvB.Close()

	// Target C: unauthorized sibling port on 127.0.0.1 (MUST be blocked by ROE lock!)
	srvUnauthorized := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("SHOULD_NEVER_REACH"))
	}))
	defer srvUnauthorized.Close()

	ca, err := LoadOrCreateAuthority(t.TempDir())
	if err != nil {
		t.Fatalf("LoadOrCreateAuthority: %v", err)
	}

	uA, _ := url.Parse(srvA.URL)
	uB, _ := url.Parse(srvB.URL)

	recProxy := NewRecordingProxy(ca, true)
	// Authorize ONLY srvA and srvB host:ports (srvUnauthorized stays blocked!)
	recProxy.SetAllowedTargets([]string{uA.Host, uB.Host}, true)

	proxySrv := httptest.NewServer(recProxy)
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)

	// Client deliberately keeps a SINGLE persistent TCP socket open to the proxy
	// (the exact trigger condition for go-mitmproxy CVE-2026-138591!).
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:               http.ProxyURL(proxyURL),
			MaxIdleConnsPerHost: 1,
		},
	}

	// Request 1 -> Host A
	reqA, _ := http.NewRequest(http.MethodGet, srvA.URL+"/step1", nil)
	reqA.Header.Set("Authorization", "Bearer SECRET_FOR_HOST_A")
	respA, err := client.Do(reqA)
	if err != nil {
		t.Fatalf("reqA failed: %v", err)
	}
	bodyA, _ := io.ReadAll(respA.Body)
	respA.Body.Close()
	if string(bodyA) != "ORIGIN_A" {
		t.Fatalf("expected ORIGIN_A, got %q", string(bodyA))
	}

	// Request 2 (reusing client->proxy keep-alive!) -> Host B with Host B's secret token
	reqB, _ := http.NewRequest(http.MethodGet, srvB.URL+"/step2", nil)
	reqB.Header.Set("Authorization", "Bearer SECRET_FOR_HOST_B")
	respB, err := client.Do(reqB)
	if err != nil {
		t.Fatalf("reqB failed: %v", err)
	}
	bodyB, _ := io.ReadAll(respB.Body)
	respB.Body.Close()
	if string(bodyB) != "ORIGIN_B" {
		t.Fatalf("CVE-2026-138591 REGRESSION: expected ORIGIN_B, got %q", string(bodyB))
	}
	if hostASawHostBCreds.Load() {
		t.Fatal("CRITICAL: Host A received Host B's Authorization header!")
	}

	// Request 3 -> Unauthorized sibling port srvUnauthorized MUST return 403 Forbidden!
	respC, err := client.Get(srvUnauthorized.URL + "/admin")
	if err != nil {
		t.Fatalf("reqC transport err: %v", err)
	}
	respC.Body.Close()
	if respC.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 for unauthorized port, got %d", respC.StatusCode)
	}

	// Verify captured records scrubbed raw Authorization from wire dump while preserving it for encryption!
	drained := recProxy.DrainRecords(10)
	if len(drained) != 2 {
		t.Fatalf("expected 2 captured exchanges, got %d", len(drained))
	}
	if strings.Contains(string(drained[1].RawRequestBytes), "SECRET_FOR_HOST_B") {
		t.Fatal("raw request dump leaked plaintext Authorization token instead of [ENCRYPTED_AT_REST]")
	}
	if drained[1].SensitiveHeaders["req.authorization"] != "Bearer SECRET_FOR_HOST_B" {
		t.Fatal("missing separated sensitive header for AES-256-GCM sealing")
	}
}

func TestHTTPSConnectMITMInspection(t *testing.T) {
	tlsTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("SECURE_JUICE_OK"))
	}))
	defer tlsTarget.Close()
	uTarget, _ := url.Parse(tlsTarget.URL)

	ca, err := LoadOrCreateAuthority(t.TempDir())
	if err != nil {
		t.Fatalf("LoadOrCreateAuthority: %v", err)
	}

	recProxy := NewRecordingProxy(ca, true)
	recProxy.SetInsecureSkipUpstreamVerify(true) // Trust httptest self-signed upstream in test
	recProxy.SetAllowedTargets([]string{uTarget.Host}, true)

	proxySrv := httptest.NewServer(recProxy)
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)

	rootPool := x509.NewCertPool()
	rootPool.AppendCertsFromPEM(ca.CertPEM())

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: rootPool, MinVersion: tls.VersionTLS12},
		},
	}

	resp, err := client.Get(tlsTarget.URL + "/rest/admin")
	if err != nil {
		t.Fatalf("HTTPS CONNECT MITM failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "SECURE_JUICE_OK" {
		t.Fatalf("unexpected HTTPS body: %q", string(body))
	}

	records := recProxy.DrainRecords(10)
	if len(records) != 1 || records[0].Scheme != "https" || records[0].PathAndQuery != "/rest/admin" {
		t.Fatalf("unexpected MITM captured records: %+v", records)
	}
}

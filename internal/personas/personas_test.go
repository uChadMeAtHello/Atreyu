package personas

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"atreyu/internal/crypto"
	"atreyu/internal/guard"
)

func TestAuthTwinBOLADetectionAndSoft403Rejection(t *testing.T) {
	// Mock target API with one vulnerable BOLA endpoint (/api/invoices/42)
	// and one properly protected endpoint (/api/admin/audit)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		role := r.Header.Get("X-Test-Role")

		if r.URL.Path == "/api/invoices/42" {
			// BOLA bug: returns invoice record regardless of low vs. high role!
			_, _ = w.Write([]byte(`{"invoice_id":42,"owner":"ceo@acme.example","amount_usd":94000,"ssn_last4":"9912"}`))
			return
		}
		if r.URL.Path == "/api/admin/soft403" {
			if role != "admin" {
				// Soft-403 error wrapper returning HTTP 200 -> MUST NOT false-positive!
				_, _ = w.Write([]byte(`{"error":"access_denied"}`))
				return
			}
			_, _ = w.Write([]byte(`{"users":["alice","bob"],"keys":14}`))
			return
		}
		if role != "admin" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"admin_ok"}`))
	}))
	defer srv.Close()

	adminP := Persona{Name: "Admin", PrivilegeTier: "high", HeadersPlain: map[string]string{"X-Test-Role": "admin"}}
	userP := Persona{Name: "BasicUser", PrivilegeTier: "low", HeadersPlain: map[string]string{"X-Test-Role": "user"}}

	// 1. Vulnerable BOLA endpoint MUST flag Vulnerable=true (CWE-639 High)
	vVuln, err := RunDirectDifferential(context.Background(), srv.URL+"/api/invoices/42", "GET", "", "", adminP, userP)
	if err != nil {
		t.Fatalf("RunDirectDifferential vuln: %v", err)
	}
	if !vVuln.Vulnerable || vVuln.CWE != "CWE-639" || vVuln.SchemaSimilarity < 0.99 {
		t.Fatalf("expected confirmed CWE-639 BOLA finding, got %+v", vVuln)
	}

	// 2. Soft-403 JSON error wrapper MUST NOT false-positive
	vSoft, err := RunDirectDifferential(context.Background(), srv.URL+"/api/admin/soft403", "GET", "", "", adminP, userP)
	if err != nil {
		t.Fatalf("RunDirectDifferential soft403: %v", err)
	}
	if vSoft.Vulnerable {
		t.Fatalf("false-positive on soft-403 error wrapper: %+v", vSoft)
	}

	// 3. ROE Scope Gate MUST block unapproved ports before sending any packet
	master := make([]byte, 32)
	_, _ = rand.Read(master)
	ciph, _ := crypto.NewEnvelopeCipher(master)
	svc := NewService(nil, ciph, master, nil, "")

	u, _ := url.Parse(srv.URL)
	rules := []guard.ScopeRule{{RuleEffect: "allow", TargetKind: "host_port", Pattern: u.Host}}
	if _, err := svc.ExecuteDifferentialReplay(context.Background(), rules, BOLATestRequest{
		TargetURL: "https://portal.defense.mil/api/invoices/42",
	}); err == nil {
		t.Fatal("expected ROE block on out-of-scope .mil target")
	}
}

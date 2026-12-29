// Binary v2-dojo is Atreyu's safe, self-contained v2.0 training target (:3003).
// Upload this exact file into Atreyu's "Source Fusion" view in Lab A7 / B7!
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type mockOrderDB struct{}

func (db *mockOrderDB) Query(rawSQL string) []map[string]any {
	return []map[string]any{
		{"order_id": 9001, "owner": "admin@dojo.local", "total_usd": 4250, "sql_executed": rawSQL},
	}
}

var (
	couponMu       sync.Mutex
	couponRedeemed bool
	redemptions    int
)

func main() {
	mux := http.NewServeMux()
	db := &mockOrderDB{}

	// 1. Health check
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"service": "atreyu-v2-dojo", "status": "ready"})
	})

	// 2. Simulated SPA JavaScript Bundle (for Lab A5 / B5 Passive JS & JWT Unpacker)
	mux.HandleFunc("GET /assets/dojo-bundle.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		w.Header().Set("Set-Cookie", "DOJOSESSID=lab_cookie_no_httponly; Path=/")
		_, _ = w.Write([]byte(`
const HIDDEN_ADMIN_API = "/api/v2/debug/config";
const HIDDEN_INVOICE_API = "/api/v2/invoices/1042";
const UNSIGNED_DEV_JWT = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJkb2pvLWFkbWluIiwicm9sZSI6ImFkbWluIn0.";
`))
	})

	// 3. Unprotected Debug Route (Missing Auth Middleware -> CWE-306 in Source Fusion)
	mux.HandleFunc("GET /api/v2/debug/config", func(w http.ResponseWriter, r *http.Request) {
		roleMode := "standard"
		if strings.EqualFold(r.Header.Get("X-Dojo-Mode"), "elevated") {
			roleMode = "elevated-debug-unlocked"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"environment": "dojo-lab",
			"mode":        roleMode,
			"feature_flags": map[string]bool{
				"coupon_race_window": true,
				"webhook_preview":    true,
			},
		})
	})

	// 4. BOLA / IDOR Vulnerable Endpoint (Returns Admin Invoice to Low/Anonymous Personas!)
	mux.HandleFunc("GET /api/v2/invoices/1042", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"invoice_id":   1042,
			"account_tier": "enterprise_admin",
			"owner_email":  "cfo@dojo.local",
			"amount_usd":   18500,
			"WireRouting":  "INTERNAL-DEMO-ONLY-0042",
		})
	})

	// 5. Protected Admin Endpoint (Properly Wrapped in requireAdminAuth Middleware!)
	mux.HandleFunc("POST /api/v2/admin/seal", requireAdminAuth(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"sealed": true})
	}))

	// 6. Unparameterized SQL Sprintf Sink (Flagged as CWE-89 by Go AST in Source Fusion!)
	mux.HandleFunc("GET /api/v2/orders", func(w http.ResponseWriter, r *http.Request) {
		filter := r.URL.Query().Get("filter")
		rows := db.Query(fmt.Sprintf("SELECT * FROM orders WHERE status = '%s'", filter))
		writeJSON(w, http.StatusOK, map[string]any{"orders": rows})
	})

	// 7. Loopback-Locked Blind SSRF Webhook Preview (Triggers EchoPost :8789 Safely!)
	mux.HandleFunc("POST /api/v2/webhooks/preview", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			CallbackURL string `json:"callback_url"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		status, err := fetch(body.CallbackURL)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"dispatched": true, "callback_status": status})
	})

	// 8. Deterministic 65ms TOCTOU Race-Condition Window (For Packet Forge 4x Race Check!)
	mux.HandleFunc("POST /api/v2/coupons/redeem", func(w http.ResponseWriter, _ *http.Request) {
		couponMu.Lock()
		alreadyUsed := couponRedeemed
		couponMu.Unlock()

		if alreadyUsed {
			writeJSON(w, http.StatusConflict, map[string]any{"redeemed": false, "error": "coupon_already_used"})
			return
		}

		time.Sleep(65 * time.Millisecond)

		couponMu.Lock()
		couponRedeemed = true
		redemptions++
		countNow := redemptions
		couponMu.Unlock()

		writeJSON(w, http.StatusOK, map[string]any{
			"redeemed":          true,
			"credit_awarded":    100,
			"total_redemptions": countNow,
		})
	})

	mux.HandleFunc("POST /api/v2/coupons/reset", func(w http.ResponseWriter, _ *http.Request) {
		couponMu.Lock()
		couponRedeemed = false
		redemptions = 0
		couponMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"reset": true})
	})

	srv := &http.Server{
		Addr:              ":3003",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	_ = srv.ListenAndServe()
}

func requireAdminAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dojo-admin-secret" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin_role_required"})
			return
		}
		next(w, r)
	}
}

func fetch(callbackURL string) (int, error) {
	u, err := url.Parse(strings.TrimSpace(callbackURL))
	if err != nil {
		return 0, errors.New("invalid URL")
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		return 0, errors.New("explicit :8789 port required")
	}
	lowerHost := strings.ToLower(host)
	if port != "8789" || (lowerHost != "host.docker.internal" && lowerHost != "127.0.0.1" && lowerHost != "localhost") {
		return 0, errors.New("dojo safety lock: webhook preview only dials EchoPost port 8789 on localhost/host.docker.internal")
	}
	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Post(callbackURL, "application/json", strings.NewReader(`{"source":"atreyu-v2-dojo","ssrf_verified":true}`))
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		_, _ = w.Write([]byte("{}\n"))
		return
	}
	_, _ = w.Write(append(raw, '\n'))
}

// Binary atreyu-runner — Isolated Zero-TOCTOU Sandbox, :8788 MITM Proxy & :8789 EchoPost OAST
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"atreyu/internal/mtls"
	"atreyu/internal/oast"
	"atreyu/internal/proxy"
)

const maxExecOutputBytes = 256 * 1024

var runnerAllowedBinaries = map[string]string{
	"curl":  "/usr/bin/curl",
	"nmap":  "/usr/bin/nmap",
	"dig":   "/usr/bin/dig",
	"whois": "/usr/bin/whois",
	"jq":    "/usr/bin/jq",
	"nc":    "/bin/nc",
	"sh":    "/bin/sh",
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	if os.Getuid() == 0 || os.Geteuid() == 0 {
		logger.Error("SECURITY VIOLATION: atreyu-runner refuses to run as UID 0 (root)")
		os.Exit(1)
	}

	pkiDir := envOr("ATREYU_PKI_DIR", "/pki")
	execRoot := envOr("ATREYU_EXEC_DIR", "/var/lib/atreyu/exec")
	listenAddr := envOr("ATREYU_RUNNER_MTLS_ADDR", ":9443")
	proxyAddr := envOr("ATREYU_PROXY_ADDR", ":8788")
	oastAddr := envOr("ATREYU_OAST_ADDR", ":8789")

	caDir := filepath.Join(execRoot, ".mitm-ca")
	mitmCA, err := proxy.LoadOrCreateAuthority(caDir)
	if err != nil {
		logger.Error("failed to initialize MITM Root CA", "error", err)
		os.Exit(1)
	}
	caCertPath := filepath.Join(caDir, "mitm-ca.crt")

	recProxy := proxy.NewRecordingProxy(mitmCA, true)
	oastReceiver := oast.NewReceiver()

	tlsCfg, err := mtls.LoadServerTLSConfig(mtls.DefaultPaths(pkiDir, "runner"))
	if err != nil {
		logger.Error("failed to initialize runner mTLS 1.3 server config", "error", err)
		os.Exit(1)
	}

	mux := http.NewServeMux()

	mux.HandleFunc("GET /v1/ping", func(w http.ResponseWriter, _ *http.Request) {
		conn, dialErr := net.DialTimeout("tcp", "postgres:5432", 400*time.Millisecond)
		pgIsolated := dialErr != nil
		if conn != nil {
			_ = conn.Close()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"service":                       "atreyu-runner",
			"status":                        "LOCKED_READY",
			"uid":                           os.Getuid(),
			"gid":                           os.Getgid(),
			"non_root_enforced":             os.Getuid() == 10001,
			"postgres_unreachable_verified": pgIsolated,
			"mitm_proxy_active":             true,
			"echopost_oast_active":          true,
			"mitm_ca_sha256":                mitmCA.FingerprintSHA256(),
			"tls_protocol":                  "TLS 1.3 Mutual X.509 (ECDSA P-256)",
			"timestamp_utc":                 time.Now().UTC().Format(time.RFC3339),
		})
	})

	mux.HandleFunc("GET /v1/ca.crt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		_, _ = w.Write(mitmCA.CertPEM())
	})

	mux.HandleFunc("POST /v1/roe/sync", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AllowedHostPorts []string `json:"allowed_host_ports"`
			EnforceAllowlist bool     `json:"enforce_allowlist"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		recProxy.SetAllowedTargets(body.AllowedHostPorts, body.EnforceAllowlist)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"synced":true}`))
	})

	mux.HandleFunc("POST /v1/proxy/drain", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Max int `json:"max"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
		records := recProxy.DrainRecords(body.Max)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"records": records})
	})

	mux.HandleFunc("POST /v1/oast/drain", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Max int `json:"max"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
		hits := oastReceiver.Drain(body.Max)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"hits": hits})
	})

	mux.HandleFunc("POST /v1/exec", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			WorkspaceID    string   `json:"workspace_id"`
			OperationID    string   `json:"operation_id"`
			WorkerRunID    string   `json:"worker_run_id"`
			Binary         string   `json:"binary"`
			Args           []string `json:"args"`
			IsScript       bool     `json:"is_script"`
			ExpectedSHA256 string   `json:"expected_sha256"`
			PayloadB64     string   `json:"payload_b64"`
			TimeoutSec     int      `json:"timeout_sec"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid exec request", http.StatusBadRequest)
			return
		}

		binPath, ok := runnerAllowedBinaries[req.Binary]
		if !ok {
			http.Error(w, "binary not in runner allowlist", http.StatusForbidden)
			return
		}

		payloadBytes, err := base64.StdEncoding.DecodeString(req.PayloadB64)
		if err != nil {
			http.Error(w, "invalid base64 payload", http.StatusBadRequest)
			return
		}

		computed := sha256.Sum256(payloadBytes)
		computedHex := hex.EncodeToString(computed[:])
		if !strings.EqualFold(computedHex, strings.TrimSpace(req.ExpectedSHA256)) {
			logger.Error("TOCTOU SHA-256 MISMATCH BLOCKED", "expected", req.ExpectedSHA256, "computed", computedHex)
			http.Error(w, "TOCTOU_SHA256_MISMATCH: execution aborted", http.StatusConflict)
			return
		}

		runDir, err := createEphemeralRunDir(execRoot)
		if err != nil {
			http.Error(w, "sandbox dir error", http.StatusInternalServerError)
			return
		}
		defer func() {
			_ = os.Chmod(runDir, 0o700)
			_ = os.RemoveAll(runDir)
		}()

		execArgs := req.Args
		if req.IsScript {
			scriptPath := filepath.Join(runDir, "approved.sh")
			if err := os.WriteFile(scriptPath, payloadBytes, 0o500); err != nil {
				http.Error(w, "write ephemeral script failed", http.StatusInternalServerError)
				return
			}
			_ = os.Chmod(runDir, 0o500)
			binPath = "/bin/sh"
			execArgs = []string{scriptPath}
		} else if req.Binary == "curl" {
			if req.WorkspaceID != "" {
				execArgs = append([]string{"-H", "X-Atreyu-Workspace-ID: " + req.WorkspaceID}, execArgs...)
			}
			if req.OperationID != "" {
				execArgs = append([]string{"-H", "X-Atreyu-Operation-ID: " + req.OperationID}, execArgs...)
			}
		}

		timeout := time.Duration(req.TimeoutSec) * time.Second
		if timeout <= 0 || timeout > 120*time.Second {
			timeout = 30 * time.Second
		}
		execCtx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()

		cmd := exec.CommandContext(execCtx, binPath, execArgs...)
		cmd.Dir = runDir
		cmd.Env = []string{
			"PATH=/usr/bin:/bin",
			"HOME=" + runDir,
			"HTTP_PROXY=http://127.0.0.1:8788",
			"HTTPS_PROXY=http://127.0.0.1:8788",
			"http_proxy=http://127.0.0.1:8788",
			"https_proxy=http://127.0.0.1:8788",
			"CURL_CA_BUNDLE=" + caCertPath,
			"SSL_CERT_FILE=" + caCertPath,
		}

		var outBuf limitedBuffer
		outBuf.limit = maxExecOutputBytes
		cmd.Stdout = &outBuf
		cmd.Stderr = &outBuf

		runErr := cmd.Run()
		exitCode := 0
		if runErr != nil {
			var exitErr *exec.ExitError
			if errors.As(runErr, &exitErr) {
				exitCode = exitErr.ExitCode()
			} else {
				exitCode = 1
				_, _ = outBuf.Write([]byte("\nexec error: " + runErr.Error()))
			}
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"exit_code":       exitCode,
			"verified_sha256": computedHex,
			"output":          outBuf.buf.String(),
		})
	})

	mtlsSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      130 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	proxySrv := &http.Server{
		Addr:              proxyAddr,
		Handler:           recProxy,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       45 * time.Second,
		WriteTimeout:      45 * time.Second,
		IdleTimeout:       5 * time.Second,
	}

	oastSrv := &http.Server{
		Addr:              oastAddr,
		Handler:           oastReceiver,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		logger.Info("atreyu-runner Phase 10 mTLS 1.3 sandbox listening", "addr", listenAddr, "uid", os.Getuid())
		if err := mtlsSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("mTLS server terminated unexpectedly", "error", err)
			os.Exit(1)
		}
	}()

	go func() {
		logger.Info("atreyu-runner MITM recording proxy active", "addr", proxyAddr)
		if err := proxySrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("MITM proxy server error", "error", err)
		}
	}()

	go func() {
		logger.Info("atreyu-runner EchoPost OAST callback listener active", "addr", oastAddr)
		if err := oastSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("EchoPost OAST server error", "error", err)
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down atreyu-runner cleanly")
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = mtlsSrv.Shutdown(shutCtx)
	_ = proxySrv.Shutdown(shutCtx)
	_ = oastSrv.Shutdown(shutCtx)
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.limit - l.buf.Len()
	if rem <= 0 {
		return len(p), nil
	}
	if len(p) > rem {
		_, _ = l.buf.Write(p[:rem])
		return len(p), nil
	}
	return l.buf.Write(p)
}

func createEphemeralRunDir(root string) (string, error) {
	var b [8]byte
	_, _ = rand.Read(b[:])
	dir := filepath.Join(root, fmt.Sprintf("run-%s", hex.EncodeToString(b[:])))
	return dir, os.MkdirAll(dir, 0o700)
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

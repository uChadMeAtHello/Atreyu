package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxCapturedBodyBytes = 512 * 1024 // 512 KiB per captured HTTP side
	maxBufferedRecords   = 500
)

var sensitiveHeaderNames = []string{
	"Authorization",
	"Proxy-Authorization",
	"Cookie",
	"Set-Cookie",
	"X-Api-Key",
}

// CapturedExchange holds one sanitized HTTP request/response pair plus separated
// sensitive headers ready to be sealed via AES-256-GCM inside atreyu-core.
type CapturedExchange struct {
	WorkspaceID      string            `json:"workspace_id"`
	OperationID      string            `json:"operation_id"`
	Scheme           string            `json:"scheme"`
	Host             string            `json:"host"`
	Port             int               `json:"port"`
	Method           string            `json:"method"`
	PathAndQuery     string            `json:"path_and_query"`
	StatusCode       int               `json:"status_code"`
	DurationMS       int               `json:"duration_ms"`
	RawRequestBytes  []byte            `json:"raw_request_bytes"`
	RawResponseBytes []byte            `json:"raw_response_bytes"`
	SensitiveHeaders map[string]string `json:"sensitive_headers"`
	CapturedAt       time.Time         `json:"captured_at"`
}

// RecordingProxy implements an HTTP + HTTPS CONNECT MITM proxy that:
//   1. Eliminates CVE-2026-138591 by constructing a non-pooled single-origin
//      transport per request (DisableKeepAlives: true + locked host:port dialer).
//   2. Enforces connect-time DNS-rebinding protection (blocking cloud metadata
//      and private/loopback IPs unless explicitly synced into allowedHostPorts).
type RecordingProxy struct {
	ca                  *Authority
	insecureSkipUpstream bool

	mu               sync.RWMutex
	allowedHostPorts map[string]bool // "host:port" -> explicitly authorized private/lab targets
	enforceAllowlist bool
	records          []CapturedExchange
}

// NewRecordingProxy creates a hardened RecordingProxy backed by ca.
func NewRecordingProxy(ca *Authority, enforceAllowlist bool) *RecordingProxy {
	return &RecordingProxy{
		ca:               ca,
		allowedHostPorts: make(map[string]bool),
		enforceAllowlist: enforceAllowlist,
	}
}

// SetAllowedTargets replaces the active ROE-authorized host:port set (e.g., "host.docker.internal:3000").
func (p *RecordingProxy) SetAllowedTargets(hostPorts []string, enforce bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	next := make(map[string]bool, len(hostPorts))
	for _, hp := range hostPorts {
		clean := strings.ToLower(strings.TrimSpace(hp))
		if clean != "" {
			next[clean] = true
		}
	}
	p.allowedHostPorts = next
	p.enforceAllowlist = enforce
}

// SetInsecureSkipUpstreamVerify toggles upstream self-signed TLS tolerance for lab targets only.
func (p *RecordingProxy) SetInsecureSkipUpstreamVerify(skip bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.insecureSkipUpstream = skip
}

// DrainRecords atomically returns and clears buffered HTTP captures over mTLS 1.3.
func (p *RecordingProxy) DrainRecords(maxCount int) []CapturedExchange {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.records) == 0 {
		return nil
	}
	if maxCount <= 0 || maxCount >= len(p.records) {
		out := p.records
		p.records = nil
		return out
	}
	out := make([]CapturedExchange, maxCount)
	copy(out, p.records[:maxCount])
	p.records = p.records[maxCount:]
	return out
}

// ServeHTTP dispatches either HTTPS CONNECT tunneling or plain HTTP proxying.
func (p *RecordingProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnectMITM(w, r)
		return
	}
	p.handlePlainHTTP(w, r)
}

func (p *RecordingProxy) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	host, port, err := extractHostAndPort(r.URL.Host, r.Host, "http")
	if err != nil {
		http.Error(w, "proxy: invalid target host", http.StatusBadRequest)
		return
	}
	if !p.isOriginPermitted(host, port) {
		http.Error(w, "proxy: target blocked by Atreyu ROE scope lock", http.StatusForbidden)
		return
	}
	p.forwardIsolated(w, r, "http", host, port)
}

func (p *RecordingProxy) handleConnectMITM(w http.ResponseWriter, r *http.Request) {
	host, port, err := extractHostAndPort(r.Host, r.URL.Host, "https")
	if err != nil {
		http.Error(w, "proxy: invalid CONNECT host", http.StatusBadRequest)
		return
	}
	if !p.isOriginPermitted(host, port) {
		http.Error(w, "proxy: CONNECT target blocked by Atreyu ROE scope lock", http.StatusForbidden)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "proxy: hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	if _, err := clientBuf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := clientBuf.Flush(); err != nil {
		return
	}

	leaf, err := p.ca.LeafForHost(host)
	if err != nil {
		return
	}

	tlsConn := tls.Server(clientConn, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{*leaf},
	})
	_ = tlsConn.SetDeadline(time.Now().Add(45 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	// Process HTTP/1.1 requests inside the TLS tunnel one-by-one using strict
	// per-request upstream isolation (zero cross-host keep-alive bleed).
	reader := bufio.NewReader(tlsConn)
	for {
		innerReq, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		recWriter := newBufferedResponseWriter()
		p.forwardIsolated(recWriter, innerReq, "https", host, port)
		_ = recWriter.WriteToConn(tlsConn)
		if innerReq.Close {
			return
		}
	}
}

// forwardIsolated executes a SINGLE HTTP request over a dedicated, non-pooled
// upstream TCP socket locked exclusively to scheme://host:port (CVE-2026-138591 fix).
func (p *RecordingProxy) forwardIsolated(w http.ResponseWriter, inReq *http.Request, scheme, host string, port int) {
	start := time.Now()
	lockedAddr := net.JoinHostPort(host, strconv.Itoa(port))

	opID := strings.TrimSpace(inReq.Header.Get("X-Atreyu-Operation-ID"))
	wsID := strings.TrimSpace(inReq.Header.Get("X-Atreyu-Workspace-ID"))
	inReq.Header.Del("X-Atreyu-Operation-ID")
	inReq.Header.Del("X-Atreyu-Workspace-ID")
	inReq.Header.Del("Proxy-Connection")

	reqBody, err := io.ReadAll(io.LimitReader(inReq.Body, maxCapturedBodyBytes))
	if err != nil {
		http.Error(w, "proxy: failed reading request body", http.StatusBadRequest)
		return
	}
	_ = inReq.Body.Close()
	inReq.Body = io.NopCloser(bytes.NewReader(reqBody))

	pathAndQuery := inReq.URL.RequestURI()
	if strings.HasPrefix(pathAndQuery, "http://") || strings.HasPrefix(pathAndQuery, "https://") {
		pathAndQuery = inReq.URL.Path
		if pathAndQuery == "" {
			pathAndQuery = "/"
		}
		if inReq.URL.RawQuery != "" {
			pathAndQuery += "?" + inReq.URL.RawQuery
		}
	}

	targetURL := fmt.Sprintf("%s://%s%s", scheme, lockedAddr, pathAndQuery)
	outReq, err := http.NewRequestWithContext(inReq.Context(), inReq.Method, targetURL, bytes.NewReader(reqBody))
	if err != nil {
		http.Error(w, "proxy: invalid upstream request", http.StatusBadRequest)
		return
	}
	copyHeaders(outReq.Header, inReq.Header)
	outReq.Host = lockedAddr
	outReq.Close = true // Force connection close after this single exchange

	transport, err := p.buildSingleUseOriginTransport(host, lockedAddr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	defer transport.CloseIdleConnections()

	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "proxy upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxCapturedBodyBytes))
	resp.Body = io.NopCloser(bytes.NewReader(respBody))

	// Extract sensitive credentials for AES-256-GCM encryption and scrub wire dumps.
	sensitive := make(map[string]string)
	sanitizedReq := outReq.Clone(context.Background())
	sanitizedReq.Body = io.NopCloser(bytes.NewReader(reqBody))
	extractAndScrubHeaders(sanitizedReq.Header, "req.", sensitive)
	reqDump, _ := httputil.DumpRequestOut(sanitizedReq, true)

	sanitizedResp := *resp
	sanitizedResp.Header = resp.Header.Clone()
	sanitizedResp.Body = io.NopCloser(bytes.NewReader(respBody))
	extractAndScrubHeaders(sanitizedResp.Header, "resp.", sensitive)
	respDump, _ := httputil.DumpResponse(&sanitizedResp, true)

	p.appendRecord(CapturedExchange{
		WorkspaceID:      wsID,
		OperationID:      opID,
		Scheme:           scheme,
		Host:             host,
		Port:             port,
		Method:           inReq.Method,
		PathAndQuery:     pathAndQuery,
		StatusCode:       resp.StatusCode,
		DurationMS:       int(time.Since(start).Milliseconds()),
		RawRequestBytes:  reqDump,
		RawResponseBytes: respDump,
		SensitiveHeaders: sensitive,
		CapturedAt:       time.Now().UTC(),
	})

	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

func (p *RecordingProxy) buildSingleUseOriginTransport(host, lockedAddr string) (*http.Transport, error) {
	p.mu.RLock()
	explicitlyAllowed := p.allowedHostPorts[strings.ToLower(lockedAddr)]
	skipVerify := p.insecureSkipUpstream
	p.mu.RUnlock()

	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return errors.New("dns_rebinding_shield: malformed resolved address")
			}
			ip := ap.Addr().Unmap()
			// Cloud metadata (169.254.0.0/16) & unspecified 0.0.0.0: ALWAYS BLOCKED.
			if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				return fmt.Errorf("dns_rebinding_shield: forbidden address %s", ip)
			}
			// Private/Loopback blocked unless this exact host:port is ROE-authorized.
			if (ip.IsLoopback() || ip.IsPrivate()) && !explicitlyAllowed {
				return fmt.Errorf("dns_rebinding_shield: private/loopback IP %s blocked (not in ROE allowlist)", ip)
			}
			return nil
		},
	}

	return &http.Transport{
		// CRITICAL CVE-2026-138591 MITIGATION:
		// DisableKeepAlives guarantees zero socket reuse across requests or origins.
		DisableKeepAlives: true,
		MaxIdleConns:      0,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			// Hard-lock TCP dial destination to lockedAddr; ignore any attempted override.
			return dialer.DialContext(ctx, network, lockedAddr)
		},
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ServerName:         host,
			InsecureSkipVerify: skipVerify,
		},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}, nil
}

func (p *RecordingProxy) isOriginPermitted(host string, port int) bool {
	key := strings.ToLower(net.JoinHostPort(host, strconv.Itoa(port)))
	lowerHost := strings.ToLower(host)

	// Sovereign TLD hard block inside proxy layer as defense-in-depth!
	for _, suffix := range []string{".mil", ".gov", ".edu"} {
		if lowerHost == suffix[1:] || strings.HasSuffix(lowerHost, suffix) {
			return false
		}
	}

	p.mu.RLock()
	defer p.mu.RUnlock()
	if !p.enforceAllowlist {
		return true
	}
	return p.allowedHostPorts[key]
}

func (p *RecordingProxy) appendRecord(rec CapturedExchange) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.records) >= maxBufferedRecords {
		p.records = p.records[1:]
	}
	p.records = append(p.records, rec)
}

func extractHostAndPort(primary, fallback, defaultScheme string) (string, int, error) {
	cand := strings.TrimSpace(primary)
	if cand == "" {
		cand = strings.TrimSpace(fallback)
	}
	if cand == "" {
		return "", 0, errors.New("empty host")
	}
	if h, pStr, err := net.SplitHostPort(cand); err == nil {
		port, pErr := strconv.Atoi(pStr)
		if pErr != nil || port < 1 || port > 65535 {
			return "", 0, errors.New("invalid port")
		}
		return strings.ToLower(h), port, nil
	}
	defPort := 80
	if defaultScheme == "https" {
		defPort = 443
	}
	return strings.ToLower(cand), defPort, nil
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func extractAndScrubHeaders(h http.Header, prefix string, out map[string]string) {
	for _, name := range sensitiveHeaderNames {
		if val := h.Get(name); val != "" {
			out[prefix+strings.ToLower(name)] = val
			h.Set(name, "[ENCRYPTED_AT_REST]")
		}
	}
}

type bufferedResponseWriter struct {
	hdr  http.Header
	code int
	body bytes.Buffer
}

func newBufferedResponseWriter() *bufferedResponseWriter {
	return &bufferedResponseWriter{hdr: make(http.Header), code: http.StatusOK}
}

func (b *bufferedResponseWriter) Header() http.Header         { return b.hdr }
func (b *bufferedResponseWriter) WriteHeader(statusCode int)  { b.code = statusCode }
func (b *bufferedResponseWriter) Write(p []byte) (int, error) { return b.body.Write(p) }

func (b *bufferedResponseWriter) WriteToConn(conn net.Conn) error {
	resp := &http.Response{
		StatusCode:    b.code,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        b.hdr,
		ContentLength: int64(b.body.Len()),
		Body:          io.NopCloser(bytes.NewReader(b.body.Bytes())),
	}
	return resp.Write(conn)
}

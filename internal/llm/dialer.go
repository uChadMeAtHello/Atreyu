// SSRF & DNS-Rebinding Firewall (Eliminates CVE-2026-145662).
//
// Security Design:
//   - Upstream ARTEX blindly dialed user-supplied LLM Base URLs, allowing SSRF
//     against 127.0.0.1, internal container ports, and cloud metadata (169.254.169.254).
//   - Atreyu validates the resolved netip.Addr inside net.Dialer.Control right
//     before the kernel TCP connect() syscall. Even if an attacker uses a TTL=0
//     DNS-rebinding domain that flips to 127.0.0.1, the socket is aborted pre-handshake.
package llm

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	ErrSSRFBlocked       = errors.New("ssrf_firewall: target address blocked by security policy")
	ErrInsecureScheme    = errors.New("ssrf_firewall: public LLM endpoints must use https://")
	ErrRedirectForbidden = errors.New("ssrf_firewall: cross-origin or HTTP redirects are forbidden on LLM calls")

	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkNet = netip.MustParsePrefix("198.18.0.0/15")
)

// ValidateBaseURL enforces scheme, port, and hostname hygiene before saving or dialing a profile.
func ValidateBaseURL(rawURL string, allowPinnedLocal bool) (pinnedHostPort string, err error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return "", errors.New("invalid base_url: must be a complete URL with host")
	}
	if parsed.User != nil {
		return "", errors.New("invalid base_url: embedded userinfo credentials are forbidden")
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", errors.New("invalid base_url: scheme must be https (or http for pinned local models)")
	}
	if scheme == "http" && !allowPinnedLocal {
		return "", ErrInsecureScheme
	}

	host := parsed.Hostname()
	portStr := parsed.Port()
	if portStr == "" {
		if scheme == "https" {
			portStr = "443"
		} else {
			portStr = "80"
		}
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", errors.New("invalid base_url: port out of range 1..65535")
	}

	// If host is already an IP literal, validate it immediately.
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		ip = ip.Unmap()
		if isAlwaysForbiddenIP(ip) {
			return "", fmt.Errorf("%w: %s (metadata/unspecified/multicast)", ErrSSRFBlocked, ip)
		}
		if !allowPinnedLocal && isPrivateOrLoopbackIP(ip) {
			return "", fmt.Errorf("%w: %s (private/loopback blocked unless allow_pinned_local_host=true)", ErrSSRFBlocked, ip)
		}
	}

	return net.JoinHostPort(strings.ToLower(host), strconv.Itoa(portNum)), nil
}

// NewHardenedHTTPClient constructs an SSRF-protected, redirect-blocking, TLS 1.2+ HTTP client.
func NewHardenedHTTPClient(baseURL string, allowPinnedLocal bool, timeout time.Duration) (*http.Client, error) {
	pinnedHostPort, err := ValidateBaseURL(baseURL, allowPinnedLocal)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 90 * time.Second
	}

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("%w: invalid resolved address %q", ErrSSRFBlocked, address)
			}
			ip := ap.Addr().Unmap()

			// 1. Cloud metadata (169.254.0.0/16, fe80::/10), 0.0.0.0, multicast: ALWAYS BLOCKED.
			if isAlwaysForbiddenIP(ip) {
				return fmt.Errorf("%w: %s is unconditionally prohibited", ErrSSRFBlocked, ip)
			}

			// 2. Private/Loopback/CGNAT blocked unless explicit single host:port local pin is active.
			if isPrivateOrLoopbackIP(ip) && !allowPinnedLocal {
				return fmt.Errorf("%w: resolved private/loopback IP %s blocked", ErrSSRFBlocked, ip)
			}
			return nil
		},
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Enforce exact host:port lock when local-host pinning is enabled so a profile
			// pinned to host.docker.internal:11434 can NEVER dial host.docker.internal:3000.
			if allowPinnedLocal && !strings.EqualFold(addr, pinnedHostPort) {
				return nil, fmt.Errorf("%w: dial target %s does not match pinned local endpoint %s", ErrSSRFBlocked, addr, pinnedHostPort)
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		MaxIdleConnsPerHost:   6,
		IdleConnTimeout:       60 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// Restrict TLS 1.2 strictly to forward-secret AEAD suites (TLS 1.3 suites are fixed safe).
			CipherSuites: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			},
		},
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		// Block HTTP redirects so a compromised endpoint cannot 302-redirect into internal IPs.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return ErrRedirectForbidden
		},
	}, nil
}

func isAlwaysForbiddenIP(ip netip.Addr) bool {
	return ip.IsUnspecified() ||
		ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || // Blocks 169.254.0.0/16 (AWS/Azure/GCP IMDS) & fe80::/10
		ip.IsLinkLocalMulticast()
}

func isPrivateOrLoopbackIP(ip netip.Addr) bool {
	return ip.IsLoopback() ||
		ip.IsPrivate() || // Blocks 10/8, 172.16/12, 192.168/16, fc00::/7
		cgnatPrefix.Contains(ip) ||
		benchmarkNet.Contains(ip)
}
